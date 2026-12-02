use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::Arc;

use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::cli::ApplyArgs;
use crate::config::RolloutConfig;
use crate::error::ActivateError;
use crate::events::{ControlMsg, EventSender, PlutoEvent, WaveStatus};

/// Rollout concurrency, wave partitioning, and circuit breaker configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WavePolicy {
    pub concurrency: usize,
    pub canary: Option<usize>,
    pub batch_size: Option<usize>,
    pub canary_max_failures: usize,
    pub wave_max_failures: usize,
    pub pause_between_waves: bool,
    pub fail_fast: bool,
}

impl WavePolicy {
    /// Builds a `WavePolicy` from hive rollout defaults and CLI overrides.
    pub fn from_rollout(rollout: &RolloutConfig, args: &ApplyArgs) -> Self {
        let (canary_max_failures, wave_max_failures) = match args.max_failures {
            Some(n) => (n, n),
            None => (rollout.canary_max_failures, rollout.wave_max_failures),
        };
        Self {
            concurrency: args.concurrency.unwrap_or(rollout.concurrency).max(1),
            canary: args.canary,
            batch_size: args.batch_size,
            canary_max_failures,
            wave_max_failures,
            pause_between_waves: args.pause_between_waves,
            fail_fast: args.fail_fast,
        }
    }

    /// Returns the failure threshold allowed for `wave` before tripping.
    pub fn max_failures_for_wave(&self, wave: i32) -> usize {
        if wave == 0 {
            self.canary_max_failures
        } else {
            self.wave_max_failures
        }
    }
}

/// Ordered rollout wave containing its assigned items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaveGroup<T> {
    pub wave: i32,
    pub items: Vec<T>,
}

/// Partitions items into sequential waves according to `policy`.
pub fn partition_waves<T, FHost, FWave>(
    mut items: Vec<T>,
    policy: &WavePolicy,
    host_fn: FHost,
    wave_fn: FWave,
) -> Vec<WaveGroup<T>>
where
    FHost: Fn(&T) -> &str,
    FWave: Fn(&T) -> i32,
{
    items.sort_by(|a, b| wave_fn(a).cmp(&wave_fn(b)).then_with(|| host_fn(a).cmp(host_fn(b))));
    if items.is_empty() {
        return Vec::new();
    }

    let mut groups = Vec::new();
    let rest = match policy.canary {
        Some(c) if c > 0 => {
            let take = c.min(items.len());
            let tail = items.split_off(take);
            groups.push(WaveGroup { wave: 0, items });
            tail
        }
        _ => items,
    };

    if rest.is_empty() {
        return groups;
    }

    match policy.batch_size {
        Some(m) => {
            let size = m.max(1);
            let start_wave = if groups.is_empty() { 0 } else { 1 };
            let mut rest_iter = rest.into_iter().peekable();
            let mut offset = 0usize;
            while rest_iter.peek().is_some() {
                let chunk: Vec<T> = rest_iter.by_ref().take(size).collect();
                groups.push(WaveGroup {
                    wave: start_wave + offset as i32,
                    items: chunk,
                });
                offset += 1;
            }
        }
        None => {
            let mut by_wave: BTreeMap<i32, Vec<T>> = BTreeMap::new();
            let min_wave = if groups.is_empty() { i32::MIN } else { 1 };
            for item in rest {
                let w = wave_fn(&item).max(min_wave);
                by_wave.entry(w).or_default().push(item);
            }
            for (wave, chunk) in by_wave {
                groups.push(WaveGroup { wave, items: chunk });
            }
        }
    }

    groups
}

/// Outcome returned by a single host task inside a rollout wave.
#[derive(Debug)]
pub enum HostWaveOutcome {
    Ok,
    RolledBack,
    Failed,
    LockHeld(ActivateError),
}

/// Aggregated summary returned when `run_waves` finishes.
#[derive(Debug, Default)]
pub struct WaveRunOutcome {
    pub ok: usize,
    pub failed: usize,
    pub rolled_back: usize,
    pub lock_err: Option<ActivateError>,
    pub circuit_breaker_tripped: Option<(i32, usize, usize)>,
    pub aborted: bool,
    pub interrupted: bool,
}

/// Configuration for running sequential rollout waves.
pub struct WaveRunnerConfig {
    pub policy: WavePolicy,
    pub events: EventSender,
    pub control_rx: Option<mpsc::Receiver<ControlMsg>>,
    pub shutdown: Arc<Notify>,
    pub interactive_pause_tty: bool,
}

struct RunnerState {
    policy: WavePolicy,
    events: EventSender,
    control_rx: Option<mpsc::Receiver<ControlMsg>>,
    shut_rx: watch::Receiver<bool>,
    interactive_pause_tty: bool,
    paused: bool,
    interrupted: bool,
    aborted: bool,
    _shut_guard: AbortOnDrop,
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
struct WaveStats {
    ok: usize,
    failed: usize,
    rolled_back: usize,
    lock_err: Option<ActivateError>,
    breaker_tripped: bool,
    overridden: bool,
}

/// Executes `waves` sequentially with bounded in-wave concurrency, circuit breaking, and pause control.
pub async fn run_waves<T, F, Fut>(
    waves: Vec<WaveGroup<T>>,
    cfg: WaveRunnerConfig,
    run_host: F,
) -> WaveRunOutcome
where
    T: Send + 'static,
    F: Fn(T) -> Fut,
    Fut: Future<Output = HostWaveOutcome> + Send + 'static,
{
    let mut outcome = WaveRunOutcome::default();
    if waves.is_empty() {
        return outcome;
    }

    for group in &waves {
        cfg.events.emit(PlutoEvent::WaveState {
            wave: group.wave,
            status: WaveStatus::Pending,
            ok: 0,
            failed: 0,
            rolled_back: 0,
        });
    }

    let mut state = RunnerState::new(cfg);
    let wave_ids: Vec<i32> = waves.iter().map(|g| g.wave).collect();

    for (idx, group) in waves.into_iter().enumerate() {
        if state.interrupted || state.aborted {
            emit_aborted_waves(&state.events, &wave_ids[idx..]);
            break;
        }

        let stats = execute_single_wave(&mut state, group.wave, group.items, &run_host).await;
        outcome.ok += stats.ok;
        outcome.failed += stats.failed;
        outcome.rolled_back += stats.rolled_back;
        if outcome.lock_err.is_none() {
            outcome.lock_err = stats.lock_err;
        }

        if state.interrupted {
            outcome.interrupted = true;
            state.events.emit(PlutoEvent::WaveState {
                wave: group.wave,
                status: WaveStatus::Aborted,
                ok: stats.ok,
                failed: stats.failed,
                rolled_back: stats.rolled_back,
            });
            emit_aborted_waves(&state.events, &wave_ids[idx + 1..]);
            break;
        }

        if state.aborted {
            outcome.aborted = true;
            state.events.emit(PlutoEvent::WaveState {
                wave: group.wave,
                status: WaveStatus::Aborted,
                ok: stats.ok,
                failed: stats.failed,
                rolled_back: stats.rolled_back,
            });
            emit_aborted_waves(&state.events, &wave_ids[idx + 1..]);
            break;
        }

        if stats.breaker_tripped && !stats.overridden {
            emit_aborted_waves(&state.events, &wave_ids[idx + 1..]);
            outcome.circuit_breaker_tripped = Some((group.wave, stats.failed, stats.rolled_back));
            break;
        }

        state.events.emit(PlutoEvent::WaveState {
            wave: group.wave,
            status: WaveStatus::Completed,
            ok: stats.ok,
            failed: stats.failed,
            rolled_back: stats.rolled_back,
        });

        if idx + 1 < wave_ids.len() && (state.policy.pause_between_waves || state.paused) {
            let proceed = wait_between_waves(&mut state, wave_ids[idx + 1]).await;
            if !proceed {
                if state.interrupted {
                    outcome.interrupted = true;
                } else {
                    outcome.aborted = true;
                }
                emit_aborted_waves(&state.events, &wave_ids[idx + 1..]);
                break;
            }
        }
    }

    outcome
}

impl RunnerState {
    fn new(cfg: WaveRunnerConfig) -> Self {
        let (shut_tx, shut_rx) = watch::channel(false);
        let shutdown = Arc::clone(&cfg.shutdown);
        let handle = tokio::spawn(async move {
            shutdown.notified().await;
            let _ = shut_tx.send(true);
        });
        Self {
            policy: cfg.policy,
            events: cfg.events,
            control_rx: cfg.control_rx,
            shut_rx,
            interactive_pause_tty: cfg.interactive_pause_tty,
            paused: false,
            interrupted: false,
            aborted: false,
            _shut_guard: AbortOnDrop(handle),
        }
    }

    fn is_shutting_down(&self) -> bool {
        *self.shut_rx.borrow()
    }
}

async fn execute_single_wave<T, F, Fut>(
    state: &mut RunnerState,
    wave: i32,
    items: Vec<T>,
    run_host: &F,
) -> WaveStats
where
    T: Send + 'static,
    F: Fn(T) -> Fut,
    Fut: Future<Output = HostWaveOutcome> + Send + 'static,
{
    let mut queue: VecDeque<T> = items.into();
    let mut in_flight: JoinSet<HostWaveOutcome> = JoinSet::new();
    let mut stats = WaveStats::default();
    let limit = state.policy.max_failures_for_wave(wave);

    state.events.emit(PlutoEvent::WaveState {
        wave,
        status: WaveStatus::Active,
        ok: 0,
        failed: 0,
        rolled_back: 0,
    });

    loop {
        if state.is_shutting_down() {
            state.interrupted = true;
        }

        let stop_launching = state.interrupted
            || state.aborted
            || (state.policy.fail_fast && stats.breaker_tripped && !stats.overridden);
        while !stop_launching && !state.paused && in_flight.len() < state.policy.concurrency {
            let Some(item) = queue.pop_front() else {
                break;
            };
            in_flight.spawn(run_host(item));
        }

        if in_flight.is_empty() {
            if (stop_launching || queue.is_empty())
                && stats.breaker_tripped
                && !stats.overridden
                && !state.interrupted
                && !state.aborted
            {
                state.events.emit(PlutoEvent::WaveState {
                    wave,
                    status: WaveStatus::CircuitBreakerTripped,
                    ok: stats.ok,
                    failed: stats.failed,
                    rolled_back: stats.rolled_back,
                });
                if wait_for_breaker_override(state, wave, &stats).await {
                    stats.overridden = true;
                    state.events.emit(PlutoEvent::WaveState {
                        wave,
                        status: WaveStatus::Active,
                        ok: stats.ok,
                        failed: stats.failed,
                        rolled_back: stats.rolled_back,
                    });
                    continue;
                }
                break;
            }

            if stop_launching || (queue.is_empty() && !state.paused) {
                break;
            }
        }

        let control_open = state.control_rx.is_some();
        tokio::select! {
            Some(res) = in_flight.join_next(), if !in_flight.is_empty() => {
                record_host_result(&mut stats, res);
                let total_bad = stats.failed + stats.rolled_back;
                if total_bad > limit && !stats.overridden {
                    stats.breaker_tripped = true;
                }
                let status = if state.paused { WaveStatus::Paused } else { WaveStatus::Active };
                state.events.emit(PlutoEvent::WaveState {
                    wave,
                    status,
                    ok: stats.ok,
                    failed: stats.failed,
                    rolled_back: stats.rolled_back,
                });
            }
            msg = recv_control(&mut state.control_rx), if control_open => {
                handle_active_control(state, wave, &stats, msg);
            }
            changed = state.shut_rx.changed(), if !state.interrupted => {
                if changed.is_ok() && *state.shut_rx.borrow() {
                    state.interrupted = true;
                }
            }
        }
    }

    stats
}

fn record_host_result(
    stats: &mut WaveStats,
    res: Result<HostWaveOutcome, tokio::task::JoinError>,
) {
    match res {
        Ok(HostWaveOutcome::Ok) => stats.ok += 1,
        Ok(HostWaveOutcome::RolledBack) => stats.rolled_back += 1,
        Ok(HostWaveOutcome::Failed) => stats.failed += 1,
        Ok(HostWaveOutcome::LockHeld(err)) => {
            stats.failed += 1;
            if stats.lock_err.is_none() {
                stats.lock_err = Some(err);
            }
        }
        Err(_) => stats.failed += 1,
    }
}

fn handle_active_control(
    state: &mut RunnerState,
    wave: i32,
    stats: &WaveStats,
    msg: Option<ControlMsg>,
) {
    match msg {
        Some(ControlMsg::PauseWaves) => {
            state.paused = true;
            state.events.emit(PlutoEvent::WaveState {
                wave,
                status: WaveStatus::Paused,
                ok: stats.ok,
                failed: stats.failed,
                rolled_back: stats.rolled_back,
            });
        }
        Some(ControlMsg::ResumeWaves | ControlMsg::AdvancePausedWave) => {
            state.paused = false;
            state.events.emit(PlutoEvent::WaveState {
                wave,
                status: WaveStatus::Active,
                ok: stats.ok,
                failed: stats.failed,
                rolled_back: stats.rolled_back,
            });
        }
        Some(ControlMsg::AbortRemaining) => {
            state.aborted = true;
        }
        Some(ControlMsg::OverrideCircuitBreaker { .. }) => {}
        None => {
            state.control_rx = None;
            if state.paused {
                state.aborted = true;
            }
        }
    }
}

async fn wait_for_breaker_override(
    state: &mut RunnerState,
    wave: i32,
    _stats: &WaveStats,
) -> bool {
    if state.control_rx.is_none() {
        return false;
    }

    loop {
        if state.is_shutting_down() {
            state.interrupted = true;
            return false;
        }
        let control_open = state.control_rx.is_some();
        tokio::select! {
            msg = recv_control(&mut state.control_rx), if control_open => match msg {
                Some(ControlMsg::OverrideCircuitBreaker { wave: w }) if w == wave => return true,
                Some(ControlMsg::AbortRemaining) | None => {
                    if msg.is_none() {
                        state.control_rx = None;
                    }
                    return false;
                }
                Some(_) => {}
            },
            changed = state.shut_rx.changed() => {
                if changed.is_ok() && *state.shut_rx.borrow() {
                    state.interrupted = true;
                    return false;
                }
            }
        }
    }
}

async fn wait_between_waves(state: &mut RunnerState, next_wave: i32) -> bool {
    state.events.emit(PlutoEvent::WaveState {
        wave: next_wave,
        status: WaveStatus::Paused,
        ok: 0,
        failed: 0,
        rolled_back: 0,
    });

    if state.control_rx.is_none() {
        if !state.interactive_pause_tty {
            return false;
        }
        return wait_for_tty_enter(state, next_wave).await;
    }

    loop {
        if state.is_shutting_down() {
            state.interrupted = true;
            return false;
        }
        let control_open = state.control_rx.is_some();
        tokio::select! {
            msg = recv_control(&mut state.control_rx), if control_open => match msg {
                Some(ControlMsg::AdvancePausedWave) => return true,
                Some(ControlMsg::ResumeWaves) => {
                    state.paused = false;
                    return true;
                }
                Some(ControlMsg::PauseWaves) => {
                    state.paused = true;
                }
                Some(ControlMsg::AbortRemaining) | None => {
                    if msg.is_none() {
                        state.control_rx = None;
                    }
                    state.aborted = true;
                    return false;
                }
                Some(ControlMsg::OverrideCircuitBreaker { .. }) => {}
            },
            changed = state.shut_rx.changed() => {
                if changed.is_ok() && *state.shut_rx.borrow() {
                    state.interrupted = true;
                    return false;
                }
            }
        }
    }
}

async fn wait_for_tty_enter(state: &mut RunnerState, next_wave: i32) -> bool {
    eprintln!("Paused before wave {next_wave}. Press Enter to continue or Ctrl-C to abort...");
    let stdin_task = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)
    });
    tokio::select! {
        res = stdin_task => match res {
            Ok(Ok(n)) if n > 0 => true,
            _ => {
                state.aborted = true;
                false
            }
        },
        changed = state.shut_rx.changed() => {
            if changed.is_ok() && *state.shut_rx.borrow() {
                state.interrupted = true;
            } else {
                state.aborted = true;
            }
            false
        }
    }
}

async fn recv_control(rx: &mut Option<mpsc::Receiver<ControlMsg>>) -> Option<ControlMsg> {
    match rx {
        Some(chan) => chan.recv().await,
        None => None,
    }
}

fn emit_aborted_waves(events: &EventSender, waves: &[i32]) {
    for &wave in waves {
        events.emit(PlutoEvent::WaveState {
            wave,
            status: WaveStatus::Aborted,
            ok: 0,
            failed: 0,
            rolled_back: 0,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use crate::events::EventBus;

    #[derive(Clone)]
    struct Item {
        host: &'static str,
        wave: i32,
    }

    fn base_policy() -> WavePolicy {
        WavePolicy {
            concurrency: 4,
            canary: None,
            batch_size: None,
            canary_max_failures: 0,
            wave_max_failures: 1,
            pause_between_waves: false,
            fail_fast: false,
        }
    }

    #[test]
    fn partitions_waves_across_all_four_flag_modes() {
        let items = vec![
            Item { host: "h4", wave: 2 },
            Item { host: "h1", wave: 0 },
            Item { host: "h3", wave: 1 },
            Item { host: "h2", wave: 0 },
            Item { host: "h5", wave: 2 },
        ];

        let p_default = base_policy();
        let g1 = partition_waves(items.clone(), &p_default, |i| i.host, |i| i.wave);
        assert_eq!(
            g1.iter().map(|g| (g.wave, g.items.len())).collect::<Vec<_>>(),
            vec![(0, 2), (1, 1), (2, 2)]
        );
        assert_eq!(g1[0].items.iter().map(|i| i.host).collect::<Vec<_>>(), vec!["h1", "h2"]);

        let mut p_canary = base_policy();
        p_canary.canary = Some(1);
        let g2 = partition_waves(items.clone(), &p_canary, |i| i.host, |i| i.wave);
        assert_eq!(
            g2.iter().map(|g| (g.wave, g.items.len())).collect::<Vec<_>>(),
            vec![(0, 1), (1, 2), (2, 2)]
        );
        assert_eq!(g2[0].items[0].host, "h1");
        assert_eq!(g2[1].items.iter().map(|i| i.host).collect::<Vec<_>>(), vec!["h2", "h3"]);

        let mut p_batch = base_policy();
        p_batch.batch_size = Some(2);
        let g3 = partition_waves(items.clone(), &p_batch, |i| i.host, |i| i.wave);
        assert_eq!(
            g3.iter().map(|g| (g.wave, g.items.len())).collect::<Vec<_>>(),
            vec![(0, 2), (1, 2), (2, 1)]
        );

        let mut p_both = base_policy();
        p_both.canary = Some(1);
        p_both.batch_size = Some(2);
        let g4 = partition_waves(items, &p_both, |i| i.host, |i| i.wave);
        assert_eq!(
            g4.iter().map(|g| (g.wave, g.items.len())).collect::<Vec<_>>(),
            vec![(0, 1), (1, 2), (2, 2)]
        );
    }

    #[tokio::test]
    async fn canary_circuit_breaker_halts_subsequent_waves() {
        let (tx, mut rx) = EventBus::channel();
        let waves = vec![
            WaveGroup { wave: 0, items: vec!["c1"] },
            WaveGroup { wave: 1, items: vec!["b1", "b2"] },
        ];
        let started = Arc::new(Mutex::new(Vec::new()));
        let started_ref = Arc::clone(&started);

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy: base_policy(),
                events: tx,
                control_rx: None,
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |host| {
                let s = Arc::clone(&started_ref);
                async move {
                    s.lock().unwrap().push(host);
                    HostWaveOutcome::RolledBack
                }
            },
        )
        .await;

        assert_eq!(outcome.circuit_breaker_tripped, Some((0, 0, 1)));
        assert_eq!(started.lock().unwrap().as_slice(), &["c1"]);

        let mut events = Vec::new();
        while let Some(env) = rx.recv().await {
            events.push(env.event);
        }
        assert!(events.iter().any(|e| matches!(
            e,
            PlutoEvent::WaveState {
                wave: 0,
                status: WaveStatus::CircuitBreakerTripped,
                rolled_back: 1,
                ..
            }
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            PlutoEvent::WaveState {
                wave: 1,
                status: WaveStatus::Aborted,
                ..
            }
        )));
    }

    #[tokio::test]
    async fn current_wave_finishes_by_default_and_fail_fast_stops_mid_wave() {
        let (tx, _rx) = EventBus::channel();
        let mut default_policy = base_policy();
        default_policy.concurrency = 1;
        default_policy.wave_max_failures = 0;

        let waves = vec![
            WaveGroup {
                wave: 1,
                items: vec!["h1", "h2", "h3"],
            },
            WaveGroup {
                wave: 2,
                items: vec!["h4"],
            },
        ];
        let default_count = Arc::new(AtomicUsize::new(0));
        let default_count_ref = Arc::clone(&default_count);

        let default_outcome = run_waves(
            waves.clone(),
            WaveRunnerConfig {
                policy: default_policy,
                events: tx,
                control_rx: None,
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |_| {
                let c = Arc::clone(&default_count_ref);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    HostWaveOutcome::Failed
                }
            },
        )
        .await;

        assert_eq!(default_count.load(Ordering::SeqCst), 3);
        assert_eq!(default_outcome.circuit_breaker_tripped, Some((1, 3, 0)));

        let (tx2, _rx2) = EventBus::channel();
        let mut ff_policy = base_policy();
        ff_policy.concurrency = 1;
        ff_policy.wave_max_failures = 0;
        ff_policy.fail_fast = true;

        let ff_count = Arc::new(AtomicUsize::new(0));
        let ff_count_ref = Arc::clone(&ff_count);

        let ff_outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy: ff_policy,
                events: tx2,
                control_rx: None,
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |_| {
                let c = Arc::clone(&ff_count_ref);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    HostWaveOutcome::Failed
                }
            },
        )
        .await;

        assert_eq!(ff_count.load(Ordering::SeqCst), 1);
        assert_eq!(ff_outcome.circuit_breaker_tripped, Some((1, 1, 0)));
    }

    #[tokio::test]
    async fn control_override_pause_resume_and_abort() {
        let (tx, mut rx) = EventBus::channel();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(16);
        let mut policy = base_policy();
        policy.pause_between_waves = true;

        let waves = vec![
            WaveGroup { wave: 0, items: vec!["c1"] },
            WaveGroup { wave: 1, items: vec!["b1"] },
            WaveGroup { wave: 2, items: vec!["b2"] },
        ];

        let ctrl_driver = tokio::spawn(async move {
            while let Some(env) = rx.recv().await {
                match env.event {
                    PlutoEvent::WaveState {
                        wave: 0,
                        status: WaveStatus::CircuitBreakerTripped,
                        ..
                    } => {
                        let _ = ctrl_tx.send(ControlMsg::OverrideCircuitBreaker { wave: 0 }).await;
                    }
                    PlutoEvent::WaveState {
                        wave: 1,
                        status: WaveStatus::Paused,
                        ..
                    } => {
                        let _ = ctrl_tx.send(ControlMsg::AdvancePausedWave).await;
                    }
                    PlutoEvent::WaveState {
                        wave: 2,
                        status: WaveStatus::Paused,
                        ..
                    } => {
                        let _ = ctrl_tx.send(ControlMsg::AbortRemaining).await;
                    }
                    _ => {}
                }
            }
        });

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy,
                events: tx,
                control_rx: Some(ctrl_rx),
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            |host| async move {
                if host == "c1" {
                    HostWaveOutcome::Failed
                } else {
                    HostWaveOutcome::Ok
                }
            },
        )
        .await;

        let _ = ctrl_driver.await;
        assert_eq!(outcome.ok, 1);
        assert_eq!(outcome.failed, 1);
        assert!(outcome.aborted);
        assert_eq!(outcome.circuit_breaker_tripped, None);
    }

    #[tokio::test]
    async fn control_pause_and_resume_in_wave() {
        let (tx, mut rx) = EventBus::channel();
        let (ctrl_tx, ctrl_rx) = mpsc::channel(8);
        let mut policy = base_policy();
        policy.concurrency = 1;

        let waves = vec![WaveGroup {
            wave: 0,
            items: vec!["a", "b"],
        }];

        let driver = tokio::spawn(async move {
            while let Some(env) = rx.recv().await {
                if matches!(
                    env.event,
                    PlutoEvent::WaveState {
                        wave: 0,
                        status: WaveStatus::Active,
                        ok: 0,
                        ..
                    }
                ) {
                    let _ = ctrl_tx.send(ControlMsg::PauseWaves).await;
                } else if matches!(
                    env.event,
                    PlutoEvent::WaveState {
                        wave: 0,
                        status: WaveStatus::Paused,
                        ..
                    }
                ) {
                    let _ = ctrl_tx.send(ControlMsg::ResumeWaves).await;
                }
            }
        });

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy,
                events: tx,
                control_rx: Some(ctrl_rx),
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            |_| async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                HostWaveOutcome::Ok
            },
        )
        .await;

        let _ = driver.await;
        assert_eq!(outcome.ok, 2);
        assert!(!outcome.aborted);
    }

    #[tokio::test]
    async fn shutdown_stops_queued_work_after_in_flight_settles() {
        let (tx, _rx) = EventBus::channel();
        let mut policy = base_policy();
        policy.concurrency = 1;
        let shutdown = Arc::new(Notify::new());
        let shut_clone = Arc::clone(&shutdown);
        let waves = vec![
            WaveGroup { wave: 0, items: vec!["h1", "h2"] },
            WaveGroup { wave: 1, items: vec!["h3"] },
        ];

        let outcome = run_waves(
            waves,
            WaveRunnerConfig {
                policy,
                events: tx,
                control_rx: None,
                shutdown,
                interactive_pause_tty: false,
            },
            move |_| {
                let s = Arc::clone(&shut_clone);
                async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    s.notify_waiters();
                    HostWaveOutcome::Ok
                }
            },
        )
        .await;

        assert!(outcome.interrupted);
        assert_eq!(outcome.ok, 1);
    }
}
