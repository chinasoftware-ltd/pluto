use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use snafu::ResultExt;
use tokio::sync::mpsc;

use crate::error::{CreateStateDirSnafu, EventError, WriteRunLogSnafu};

/// Maximum deploy-tool log lines retained per host in memory.
pub const MAX_HOST_LOG_LINES: usize = 2_000;

/// Maximum curated event summaries retained in memory.
pub const MAX_EVENT_ENTRIES: usize = 5_000;

const LOG_CHANNEL_CAPACITY: usize = 4_096;

static RUN_ID_SEQ: AtomicU64 = AtomicU64::new(0);

/// Timestamped wrapper around every emitted `PlutoEvent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub ts: DateTime<Utc>,
    #[serde(flatten)]
    pub event: PlutoEvent,
}

/// Subcommand mode recorded in `RunStarted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployMode {
    #[serde(alias = "plan")]
    Diff,
    Build,
    Apply,
    Rollback,
    Exec,
    Status,
    Locks,
    Replay,
}

/// Execution phase of a single host during a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPhase {
    Queued,
    Evaluating,
    Evaluated,
    Skipped,
    Building,
    BuildingOnTarget,
    Built,
    Pulling,
    Activating,
    Soaking,
    Checking,
    Finalizing,
    Running,
    Done,
    RolledBack,
    Failed,
}

/// Output stream origin for a host log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    Stdout,
    Stderr,
}

/// Rollout wave status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaveStatus {
    Pending,
    Active,
    Paused,
    Stopping,
    #[serde(alias = "circuit_breaker_tripped")]
    Stopped,
    Completed,
    Aborted,
}

/// Metadata stored inside `/run/pluto.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockInfo {
    pub engineer: String,
    pub git_rev: String,
    pub run_id: String,
    pub started_at: DateTime<Utc>,
}

/// Read-only status snapshot collected from a target host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStatusReport {
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub generation: Option<u64>,
    pub generation_age_secs: Option<u64>,
    pub current_system: Option<String>,
    pub git_rev: Option<String>,
    pub reboot_required: Option<bool>,
    pub failed_units: Vec<String>,
    pub lock: Option<LockInfo>,
    pub error: Option<String>,
}

/// Typed event emitted by Pluto workers and consumed by frontends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PlutoEvent {
    RunStarted {
        run_id: String,
        hive: String,
        git_rev: String,
        mode: DeployMode,
    },
    HostDiscovered {
        host: String,
        wave: i32,
        arch: String,
        build_on_target: bool,
    },
    HostWaveAssigned {
        host: String,
        wave: i32,
    },
    HostPhase {
        host: String,
        phase: HostPhase,
        detail: Option<String>,
    },
    HostProgress {
        host: String,
        bytes_done: u64,
        bytes_total: Option<u64>,
    },
    HostLog {
        host: String,
        stream: LogStream,
        line: String,
    },
    HostCheckResult {
        host: String,
        name: String,
        passed: bool,
        elapsed_ms: u64,
        message: String,
    },
    HostDiff {
        host: String,
        reboot_required: bool,
        summary: String,
        raw_diff: String,
    },
    HostStatus {
        host: String,
        status: Box<HostStatusReport>,
    },
    HostLocked {
        host: String,
        holder: LockInfo,
    },
    AuthTouchRequired {
        host: String,
        started_at: DateTime<Utc>,
    },
    AuthTouchCleared {
        host: String,
    },
    WaveState {
        wave: i32,
        status: WaveStatus,
        ok: usize,
        failed: usize,
        rolled_back: usize,
    },
    RunFinished {
        exit_code: i32,
        duration_ms: u64,
    },
}

/// Operator control messages sent back to the wave runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlMsg {
    PauseWaves,
    ResumeWaves,
    AdvancePausedWave,
    ContinueWave { wave: i32 },
    AbortRemaining,
}

/// Two-lane event bus prioritizing lifecycle events over bounded log lines.
pub struct EventBus;

impl EventBus {
    /// Creates a connected `(EventSender, EventReceiver)` pair.
    pub fn channel() -> (EventSender, EventReceiver) {
        let (state_tx, state_rx) = mpsc::unbounded_channel();
        let (log_tx, log_rx) = mpsc::channel(LOG_CHANNEL_CAPACITY);
        let dropped_logs = Arc::new(AtomicUsize::new(0));
        (
            EventSender {
                state_tx,
                log_tx,
                dropped_logs: Arc::clone(&dropped_logs),
            },
            EventReceiver {
                state_rx,
                log_rx,
                state_closed: false,
                log_closed: false,
                dropped_logs,
            },
        )
    }

    #[cfg(test)]
    fn with_log_capacity(capacity: usize) -> (EventSender, EventReceiver) {
        let (state_tx, state_rx) = mpsc::unbounded_channel();
        let (log_tx, log_rx) = mpsc::channel(capacity);
        let dropped_logs = Arc::new(AtomicUsize::new(0));
        (
            EventSender {
                state_tx,
                log_tx,
                dropped_logs: Arc::clone(&dropped_logs),
            },
            EventReceiver {
                state_rx,
                log_rx,
                state_closed: false,
                log_closed: false,
                dropped_logs,
            },
        )
    }
}

/// Cloneable handle used by workers to publish events.
#[derive(Clone)]
pub struct EventSender {
    state_tx: mpsc::UnboundedSender<EventEnvelope>,
    log_tx: mpsc::Sender<EventEnvelope>,
    dropped_logs: Arc<AtomicUsize>,
}

impl EventSender {
    /// Emits a `PlutoEvent` stamped with the current UTC time.
    pub fn emit(&self, event: PlutoEvent) {
        let env = EventEnvelope {
            ts: Utc::now(),
            event,
        };
        if matches!(env.event, PlutoEvent::HostLog { .. }) {
            if self.log_tx.try_send(env).is_err() {
                self.dropped_logs.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            let _ = self.state_tx.send(env);
        }
    }

    /// Emits a `HostLog` event for `host`.
    pub fn emit_log(&self, host: impl Into<String>, stream: LogStream, line: impl Into<String>) {
        self.emit(PlutoEvent::HostLog {
            host: host.into(),
            stream,
            line: line.into(),
        });
    }

    /// Returns the count of log lines dropped due to channel backpressure.
    pub fn dropped_logs(&self) -> usize {
        self.dropped_logs.load(Ordering::Relaxed)
    }
}

/// Receiving end of the two-lane event bus.
pub struct EventReceiver {
    state_rx: mpsc::UnboundedReceiver<EventEnvelope>,
    log_rx: mpsc::Receiver<EventEnvelope>,
    state_closed: bool,
    log_closed: bool,
    dropped_logs: Arc<AtomicUsize>,
}

impl EventReceiver {
    /// Receives the next event, prioritizing lifecycle events over log lines.
    pub async fn recv(&mut self) -> Option<EventEnvelope> {
        loop {
            match (self.state_closed, self.log_closed) {
                (true, true) => return None,
                (false, true) => match self.state_rx.recv().await {
                    Some(env) => return Some(env),
                    None => self.state_closed = true,
                },
                (true, false) => match self.log_rx.recv().await {
                    Some(env) => return Some(env),
                    None => self.log_closed = true,
                },
                (false, false) => {
                    tokio::select! {
                        biased;
                        maybe_state = self.state_rx.recv() => match maybe_state {
                            Some(env) => return Some(env),
                            None => self.state_closed = true,
                        },
                        maybe_log = self.log_rx.recv() => match maybe_log {
                            Some(env) => return Some(env),
                            None => self.log_closed = true,
                        },
                    }
                }
            }
        }
    }

    /// Receives an already-buffered event without awaiting, prioritizing lifecycle events.
    pub fn try_recv(&mut self) -> Option<EventEnvelope> {
        if !self.state_closed {
            match self.state_rx.try_recv() {
                Ok(env) => return Some(env),
                Err(mpsc::error::TryRecvError::Disconnected) => self.state_closed = true,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
        }
        if !self.log_closed {
            match self.log_rx.try_recv() {
                Ok(env) => return Some(env),
                Err(mpsc::error::TryRecvError::Disconnected) => self.log_closed = true,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
        }
        None
    }

    /// Returns the number of dropped log events observed on the sender side.
    pub fn dropped_logs(&self) -> usize {
        self.dropped_logs.load(Ordering::Relaxed)
    }
}

/// Appends `EventEnvelope` records as JSONL lines to the run log file.
pub struct RunRecorder {
    path: PathBuf,
    writer: BufWriter<File>,
}

impl RunRecorder {
    /// Creates a run recorder under `$XDG_STATE_HOME/pluto/runs` or `~/.local/state/pluto/runs`.
    pub fn create(run_id: &str) -> Result<Self, EventError> {
        let base = default_runs_dir();
        Self::create_in(&base, run_id)
    }

    /// Creates a run recorder inside `dir` for `<run_id>.jsonl`.
    pub fn create_in(dir: &Path, run_id: &str) -> Result<Self, EventError> {
        std::fs::create_dir_all(dir).context(CreateStateDirSnafu {
            path: dir.to_path_buf(),
        })?;
        let path = dir.join(format!("{run_id}.jsonl"));
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .context(WriteRunLogSnafu { path: path.clone() })?;
        Ok(Self {
            path,
            writer: BufWriter::new(file),
        })
    }

    /// Serializes and flushes one event line.
    pub fn record(&mut self, env: &EventEnvelope) -> Result<(), EventError> {
        let mut line = serde_json::to_string(env).map_err(|source| EventError::WriteRunLog {
            path: self.path.clone(),
            source: std::io::Error::other(source),
        })?;
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .and_then(|()| self.writer.flush())
            .context(WriteRunLogSnafu {
                path: self.path.clone(),
            })
    }

    /// Returns the path of the JSONL file being written.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Generates a unique, sortable run identifier.
pub fn generate_run_id() -> String {
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let pid = std::process::id();
    let seq = RUN_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{ts}-{pid:x}-{seq}")
}

/// Returns the default directory storing JSONL run logs.
pub fn default_runs_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(xdg).join("pluto/runs");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/state/pluto/runs");
    }
    std::env::temp_dir().join("pluto/runs")
}

/// Single deploy-tool output line retained on a host view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub ts: DateTime<Utc>,
    pub stream: LogStream,
    pub line: String,
}

/// Check outcome recorded for a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResultView {
    pub name: String,
    pub passed: bool,
    pub elapsed_ms: u64,
    pub message: String,
}

/// Diff summary recorded for a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDiffView {
    pub reboot_required: bool,
    pub summary: String,
    pub raw_diff: String,
}

/// Projected per-host state maintained by `AppState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostView {
    pub name: String,
    pub wave: i32,
    pub arch: String,
    pub build_on_target: bool,
    pub phase: HostPhase,
    pub detail: Option<String>,
    pub bytes_done: u64,
    pub bytes_total: Option<u64>,
    pub logs: VecDeque<LogLine>,
    pub checks: Vec<CheckResultView>,
    pub diff: Option<HostDiffView>,
    pub status: Option<HostStatusReport>,
    pub lock_holder: Option<LockInfo>,
    pub auth_touch_since: Option<DateTime<Utc>>,
    pub last_transition: DateTime<Utc>,
}

impl HostView {
    fn new(
        name: String,
        wave: i32,
        arch: String,
        build_on_target: bool,
        ts: DateTime<Utc>,
    ) -> Self {
        Self {
            name,
            wave,
            arch,
            build_on_target,
            phase: HostPhase::Queued,
            detail: None,
            bytes_done: 0,
            bytes_total: None,
            logs: VecDeque::new(),
            checks: Vec::new(),
            diff: None,
            status: None,
            lock_holder: None,
            auth_touch_since: None,
            last_transition: ts,
        }
    }

    fn push_log(&mut self, ts: DateTime<Utc>, stream: LogStream, line: String) {
        if self.logs.len() == MAX_HOST_LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(LogLine { ts, stream, line });
    }
}

/// Projected per-wave counters maintained by `AppState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaveView {
    pub wave: i32,
    pub status: WaveStatus,
    pub ok: usize,
    pub failed: usize,
    pub rolled_back: usize,
}

/// Severity level for curated event entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventSeverity {
    Info,
    Warn,
    Error,
}

/// Curated event entry shown in event streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSummary {
    pub ts: DateTime<Utc>,
    pub severity: EventSeverity,
    pub scope: String,
    pub message: String,
}

/// Pure projection of a Pluto run built by reducing `EventEnvelope` values.
#[derive(Debug, Clone, Default)]
pub struct AppState {
    pub run_id: String,
    pub hive: String,
    pub git_rev: String,
    pub mode: Option<DeployMode>,
    pub hosts: BTreeMap<String, HostView>,
    pub waves: BTreeMap<i32, WaveView>,
    pub events: VecDeque<EventSummary>,
    pub exit_code: Option<i32>,
    pub duration_ms: Option<u64>,
    pub dropped_logs: usize,
}

impl AppState {
    /// Applies one `EventEnvelope` to update projected host, wave, and run state.
    pub fn apply(&mut self, env: &EventEnvelope) {
        let ts = env.ts;
        match &env.event {
            PlutoEvent::RunStarted {
                run_id,
                hive,
                git_rev,
                mode,
            } => {
                self.run_id = run_id.clone();
                self.hive = hive.clone();
                self.git_rev = git_rev.clone();
                self.mode = Some(*mode);
                self.push_event(ts, EventSeverity::Info, hive, format!("run started ({mode:?})"));
            }
            PlutoEvent::HostDiscovered {
                host,
                wave,
                arch,
                build_on_target,
            } => {
                self.hosts.insert(
                    host.clone(),
                    HostView::new(host.clone(), *wave, arch.clone(), *build_on_target, ts),
                );
                self.waves.entry(*wave).or_insert(WaveView {
                    wave: *wave,
                    status: WaveStatus::Pending,
                    ok: 0,
                    failed: 0,
                    rolled_back: 0,
                });
            }
            PlutoEvent::HostWaveAssigned { host, wave } => {
                let old_wave = self.hosts.get(host).map(|h| h.wave);
                let entry = self.ensure_host(host, ts);
                entry.wave = *wave;
                self.waves.entry(*wave).or_insert(WaveView {
                    wave: *wave,
                    status: WaveStatus::Pending,
                    ok: 0,
                    failed: 0,
                    rolled_back: 0,
                });
                if let Some(prev) = old_wave
                    && prev != *wave
                    && !self.hosts.values().any(|h| h.wave == prev)
                    && self.waves.get(&prev).is_some_and(|w| {
                        w.status == WaveStatus::Pending
                            && w.ok == 0
                            && w.failed == 0
                            && w.rolled_back == 0
                    })
                {
                    self.waves.remove(&prev);
                }
            }
            PlutoEvent::HostPhase {
                host,
                phase,
                detail,
            } => self.apply_host_phase(ts, host, *phase, detail),
            PlutoEvent::HostProgress {
                host,
                bytes_done,
                bytes_total,
            } => {
                let entry = self.ensure_host(host, ts);
                entry.bytes_done = *bytes_done;
                entry.bytes_total = *bytes_total;
            }
            PlutoEvent::HostLog { host, stream, line } => {
                let entry = self.ensure_host(host, ts);
                entry.push_log(ts, *stream, line.clone());
            }
            PlutoEvent::HostCheckResult {
                host,
                name,
                passed,
                elapsed_ms,
                message,
            } => {
                let entry = self.ensure_host(host, ts);
                entry.checks.push(CheckResultView {
                    name: name.clone(),
                    passed: *passed,
                    elapsed_ms: *elapsed_ms,
                    message: message.clone(),
                });
                if !passed {
                    self.push_event(
                        ts,
                        EventSeverity::Error,
                        host,
                        format!("check '{name}' failed: {message}"),
                    );
                }
            }
            PlutoEvent::HostDiff {
                host,
                reboot_required,
                summary,
                raw_diff,
            } => {
                let entry = self.ensure_host(host, ts);
                entry.diff = Some(HostDiffView {
                    reboot_required: *reboot_required,
                    summary: summary.clone(),
                    raw_diff: raw_diff.clone(),
                });
            }
            PlutoEvent::HostStatus { host, status } => {
                let entry = self.ensure_host(host, ts);
                entry.lock_holder = status.lock.clone();
                entry.status = Some((**status).clone());
                if let Some(err) = &status.error {
                    self.push_event(ts, EventSeverity::Error, host, err.clone());
                }
            }
            PlutoEvent::HostLocked { host, holder } => {
                let entry = self.ensure_host(host, ts);
                entry.lock_holder = Some(holder.clone());
                self.push_event(
                    ts,
                    EventSeverity::Warn,
                    host,
                    format!("locked by {} ({})", holder.engineer, holder.run_id),
                );
            }
            PlutoEvent::AuthTouchRequired { host, started_at } => {
                let entry = self.ensure_host(host, ts);
                entry.auth_touch_since = Some(*started_at);
                self.push_event(ts, EventSeverity::Warn, host, "touch auth required");
            }
            PlutoEvent::AuthTouchCleared { host } => {
                let entry = self.ensure_host(host, ts);
                entry.auth_touch_since = None;
            }
            PlutoEvent::WaveState {
                wave,
                status,
                ok,
                failed,
                rolled_back,
            } => {
                self.waves.insert(
                    *wave,
                    WaveView {
                        wave: *wave,
                        status: *status,
                        ok: *ok,
                        failed: *failed,
                        rolled_back: *rolled_back,
                    },
                );
                let severity = match status {
                    WaveStatus::Stopped | WaveStatus::Aborted => EventSeverity::Error,
                    WaveStatus::Paused | WaveStatus::Stopping => EventSeverity::Warn,
                    _ => EventSeverity::Info,
                };
                self.push_event(
                    ts,
                    severity,
                    &format!("W{wave}"),
                    format!("wave {wave} {status:?} (ok:{ok} failed:{failed} rbk:{rolled_back})"),
                );
            }
            PlutoEvent::RunFinished {
                exit_code,
                duration_ms,
            } => {
                self.exit_code = Some(*exit_code);
                self.duration_ms = Some(*duration_ms);
                let sev = if *exit_code == 0 {
                    EventSeverity::Info
                } else {
                    EventSeverity::Error
                };
                self.push_event(
                    ts,
                    sev,
                    &self.hive.clone(),
                    format!("run finished with exit {exit_code} in {duration_ms}ms"),
                );
            }
        }
    }

    fn apply_host_phase(
        &mut self,
        ts: DateTime<Utc>,
        host: &str,
        phase: HostPhase,
        detail: &Option<String>,
    ) {
        let entry = self.ensure_host(host, ts);
        entry.phase = phase;
        entry.detail = detail.clone();
        entry.last_transition = ts;

        match phase {
            HostPhase::RolledBack => {
                let msg = detail
                    .as_deref()
                    .map(|d| format!("rolled back: {d}"))
                    .unwrap_or_else(|| "rolled back".to_string());
                self.push_event(ts, EventSeverity::Warn, host, msg);
            }
            HostPhase::Failed => {
                let msg = detail
                    .as_deref()
                    .map(|d| format!("failed: {d}"))
                    .unwrap_or_else(|| "failed".to_string());
                self.push_event(ts, EventSeverity::Error, host, msg);
            }
            _ => {}
        }
    }

    fn ensure_host(&mut self, host: &str, ts: DateTime<Utc>) -> &mut HostView {
        self.hosts
            .entry(host.to_string())
            .or_insert_with(|| HostView::new(host.to_string(), 0, String::new(), false, ts))
    }

    fn push_event(
        &mut self,
        ts: DateTime<Utc>,
        severity: EventSeverity,
        scope: &str,
        message: impl Into<String>,
    ) {
        if self.events.len() == MAX_EVENT_ENTRIES {
            self.events.pop_front();
        }
        self.events.push_back(EventSummary {
            ts,
            severity,
            scope: scope.to_string(),
            message: message.into(),
        });
    }

    /// Returns the first host currently waiting on SSH touch authentication, if any.
    pub fn active_auth_touch_host(&self) -> Option<&str> {
        self.hosts
            .values()
            .find(|h| h.auth_touch_since.is_some())
            .map(|h| h.name.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn stamp(event: PlutoEvent) -> EventEnvelope {
        EventEnvelope {
            ts: Utc::now(),
            event,
        }
    }

    #[test]
    fn reducer_tracks_lifecycle_and_evicts_excess_logs() {
        let mut state = AppState::default();
        state.apply(&stamp(PlutoEvent::RunStarted {
            run_id: "run-1".to_string(),
            hive: "office".to_string(),
            git_rev: "abc1234".to_string(),
            mode: DeployMode::Exec,
        }));
        state.apply(&stamp(PlutoEvent::HostDiscovered {
            host: "nuc-01".to_string(),
            wave: 0,
            arch: "x86_64-linux".to_string(),
            build_on_target: false,
        }));
        state.apply(&stamp(PlutoEvent::HostPhase {
            host: "nuc-01".to_string(),
            phase: HostPhase::Running,
            detail: None,
        }));
        state.apply(&stamp(PlutoEvent::AuthTouchRequired {
            host: "nuc-01".to_string(),
            started_at: Utc::now(),
        }));
        assert!(state.hosts["nuc-01"].auth_touch_since.is_some());

        state.apply(&stamp(PlutoEvent::AuthTouchCleared {
            host: "nuc-01".to_string(),
        }));
        assert!(state.hosts["nuc-01"].auth_touch_since.is_none());

        for idx in 0..(MAX_HOST_LOG_LINES + 15) {
            state.apply(&stamp(PlutoEvent::HostLog {
                host: "nuc-01".to_string(),
                stream: LogStream::Stdout,
                line: format!("line-{idx}"),
            }));
        }

        let logs = &state.hosts["nuc-01"].logs;
        assert_eq!(logs.len(), MAX_HOST_LOG_LINES);
        assert_eq!(logs.front().unwrap().line, "line-15");
        assert_eq!(
            logs.back().unwrap().line,
            format!("line-{}", MAX_HOST_LOG_LINES + 14)
        );

        state.apply(&stamp(PlutoEvent::RunFinished {
            exit_code: 0,
            duration_ms: 42,
        }));
        assert_eq!(state.exit_code, Some(0));
        assert_eq!(state.duration_ms, Some(42));
    }

    #[tokio::test]
    async fn event_bus_prioritizes_state_events_and_drops_overflow_logs() {
        let (tx, mut rx) = EventBus::with_log_capacity(2);
        tx.emit_log("nuc-01", LogStream::Stdout, "l1");
        tx.emit_log("nuc-01", LogStream::Stdout, "l2");
        tx.emit_log("nuc-01", LogStream::Stdout, "l3");
        tx.emit(PlutoEvent::HostPhase {
            host: "nuc-01".to_string(),
            phase: HostPhase::Done,
            detail: None,
        });
        assert_eq!(tx.dropped_logs(), 1);
        drop(tx);

        let first = rx.recv().await.unwrap();
        assert!(matches!(
            first.event,
            PlutoEvent::HostPhase {
                phase: HostPhase::Done,
                ..
            }
        ));
        let second = rx.recv().await.unwrap();
        let third = rx.recv().await.unwrap();
        assert!(matches!(second.event, PlutoEvent::HostLog { .. }));
        assert!(matches!(third.event, PlutoEvent::HostLog { .. }));
        assert!(rx.recv().await.is_none());
    }

    #[test]
    fn run_recorder_round_trips_jsonl() {
        let dir = TempDir::new().unwrap();
        let mut recorder = RunRecorder::create_in(dir.path(), "test-run").unwrap();
        let ev1 = stamp(PlutoEvent::RunStarted {
            run_id: "test-run".to_string(),
            hive: "edge".to_string(),
            git_rev: "deadbeef".to_string(),
            mode: DeployMode::Status,
        });
        let ev2 = stamp(PlutoEvent::RunFinished {
            exit_code: 0,
            duration_ms: 10,
        });
        recorder.record(&ev1).unwrap();
        recorder.record(&ev2).unwrap();

        let content = std::fs::read_to_string(recorder.path()).unwrap();
        let lines: Vec<EventEnvelope> = content
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], ev1);
        assert_eq!(lines[1], ev2);
    }

    #[test]
    fn deserializes_legacy_circuit_breaker_wave_status_for_replay() {
        let raw = r#"{"ts":"2026-12-02T12:00:00Z","type":"wave_state","wave":1,"status":"circuit_breaker_tripped","ok":0,"failed":1,"rolled_back":0}"#;
        let env: EventEnvelope = serde_json::from_str(raw).unwrap();
        assert!(matches!(
            env.event,
            PlutoEvent::WaveState {
                wave: 1,
                status: WaveStatus::Stopped,
                ok: 0,
                failed: 1,
                rolled_back: 0,
            }
        ));

        let stopped_json = serde_json::to_string(&WaveStatus::Stopped).unwrap();
        assert_eq!(stopped_json, r#""stopped""#);
        let stopping_json = serde_json::to_string(&WaveStatus::Stopping).unwrap();
        assert_eq!(stopping_json, r#""stopping""#);
    }

    #[test]
    fn host_wave_assigned_moves_host_without_resetting_state_and_prunes_empty_wave() {
        let mut state = AppState::default();
        state.apply(&stamp(PlutoEvent::HostDiscovered {
            host: "a".into(),
            wave: 1,
            arch: "x86_64-linux".into(),
            build_on_target: false,
        }));
        state.apply(&stamp(PlutoEvent::HostPhase {
            host: "a".into(),
            phase: HostPhase::Built,
            detail: Some("ready".into()),
        }));
        state.apply(&stamp(PlutoEvent::HostWaveAssigned {
            host: "a".into(),
            wave: 0,
        }));

        assert_eq!(state.hosts["a"].wave, 0);
        assert_eq!(state.hosts["a"].phase, HostPhase::Built);
        assert_eq!(state.hosts["a"].detail.as_deref(), Some("ready"));
        assert!(state.waves.contains_key(&0));
        assert!(!state.waves.contains_key(&1));
    }

    #[test]
    fn event_receiver_try_recv_prioritizes_state_and_handles_closed_channels() {
        let (tx, mut rx) = EventBus::channel();
        assert!(rx.try_recv().is_none());

        tx.emit_log("h1", LogStream::Stdout, "log line");
        tx.emit(PlutoEvent::HostPhase {
            host: "h1".into(),
            phase: HostPhase::Evaluated,
            detail: None,
        });

        let first = rx.try_recv().unwrap();
        assert!(matches!(first.event, PlutoEvent::HostPhase { .. }));
        let second = rx.try_recv().unwrap();
        assert!(matches!(second.event, PlutoEvent::HostLog { .. }));
        assert!(rx.try_recv().is_none());

        drop(tx);
        assert!(rx.try_recv().is_none());
        assert!(rx.try_recv().is_none());
    }
}
