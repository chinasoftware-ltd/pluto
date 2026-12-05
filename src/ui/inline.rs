use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crossterm::cursor::MoveUp;
use crossterm::queue;
use crossterm::terminal::{Clear, ClearType};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::events::{
    AppState, DeployMode, EventEnvelope, EventReceiver, HostPhase, HostView, LogStream,
    PlutoEvent, RunRecorder, WaveStatus,
};
use crate::ui::headless::{
    format_apply_summary, format_build_summary, format_diff_summary, format_exec_summary,
    format_locks_table, format_status_table,
};
use crate::ui::theme::{format_elapsed, spinner_frame};

/// Coordinates pausing UI consumer output while an interactive TTY prompt runs.
#[derive(Clone)]
pub struct UiPauseHandle {
    seq: Arc<AtomicU64>,
    req_tx: watch::Sender<(u64, bool)>,
    ack_rx: watch::Receiver<u64>,
}

/// Consumer half of `UiPauseHandle` passed to inline or plain event consumers.
pub struct UiPauseReceiver {
    req_rx: watch::Receiver<(u64, bool)>,
    ack_tx: watch::Sender<u64>,
}

impl UiPauseReceiver {
    pub(crate) async fn changed(&mut self) -> Result<(u64, bool), ()> {
        self.req_rx.changed().await.map_err(|_| ())?;
        Ok(*self.req_rx.borrow())
    }

    pub(crate) fn ack(&self, seq: u64) {
        let _ = self.ack_tx.send(seq);
    }
}

/// RAII guard that resumes UI consumer output when dropped.
pub struct UiPauseGuard {
    seq: Arc<AtomicU64>,
    req_tx: watch::Sender<(u64, bool)>,
}

impl Drop for UiPauseGuard {
    fn drop(&mut self) {
        let next = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.req_tx.send((next, false));
    }
}

impl UiPauseHandle {
    /// Pauses consumer output, drains buffered events, and returns an RAII resume guard.
    pub async fn pause(&self) -> UiPauseGuard {
        let target = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let mut ack_rx = self.ack_rx.clone();
        let _ = self.req_tx.send((target, true));
        while *ack_rx.borrow() < target {
            if ack_rx.changed().await.is_err() {
                break;
            }
        }
        UiPauseGuard {
            seq: Arc::clone(&self.seq),
            req_tx: self.req_tx.clone(),
        }
    }
}

/// Creates a connected UI pause handle and receiver pair.
pub fn ui_pause_channel() -> (UiPauseHandle, UiPauseReceiver) {
    let (req_tx, req_rx) = watch::channel((0, false));
    let (ack_tx, ack_rx) = watch::channel(0);
    (
        UiPauseHandle {
            seq: Arc::new(AtomicU64::new(0)),
            req_tx,
            ack_rx,
        },
        UiPauseReceiver { req_rx, ack_tx },
    )
}

/// Configuration for the height-capped inline terminal renderer.
pub struct InlineConsumerConfig {
    pub no_color: bool,
    pub is_replay: bool,
    pub run_id: Option<String>,
    pub recorder: Option<RunRecorder>,
    pub pause: Option<UiPauseReceiver>,
}

/// Spawns the uncluttered inline live progress consumer for interactive terminals.
pub fn run_inline_consumer(mut rx: EventReceiver, mut cfg: InlineConsumerConfig) -> JoinHandle<AppState> {
    tokio::spawn(async move {
        let mut state = AppState::default();
        let started = Instant::now();
        let mut tick = 0u64;
        let mut rendered_lines = 0usize;
        let mut ticker = tokio::time::interval(Duration::from_millis(100));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut dirty = false;
        let mut paused = false;
        let mut pause_rx = cfg.pause.take();

        loop {
            tokio::select! {
                maybe_env = rx.recv(), if !paused => match maybe_env {
                    Some(env) => {
                        apply_inline_event(&mut state, &mut cfg, &env, &mut rendered_lines, &mut dirty);
                    }
                    None => break,
                },
                res = wait_pause_change(&mut pause_rx), if pause_rx.is_some() => match res {
                    Ok((seq, want_pause)) => {
                        paused = want_pause;
                        if paused {
                            while let Some(env) = rx.try_recv() {
                                apply_inline_event(&mut state, &mut cfg, &env, &mut rendered_lines, &mut dirty);
                            }
                            clear_live_block(&mut rendered_lines);
                            let _ = io::stdout().flush();
                            let _ = io::stderr().flush();
                        } else {
                            dirty = true;
                            ticker.reset();
                        }
                        if let Some(p) = &pause_rx {
                            p.ack(seq);
                        }
                    }
                    Err(()) => {
                        pause_rx = None;
                        paused = false;
                    }
                },
                _ = ticker.tick(), if !paused => {
                    tick = tick.wrapping_add(1);
                    if state.exit_code.is_none() && (!state.hosts.is_empty() || dirty) {
                        let (w, h) = crossterm::terminal::size().unwrap_or((100, 24));
                        let lines = build_inline_lines(&state, tick, started.elapsed(), w, h, cfg.no_color);
                        redraw_live_block(&lines, &mut rendered_lines);
                        dirty = false;
                    }
                }
            }
        }

        clear_live_block(&mut rendered_lines);
        state.dropped_logs = rx.dropped_logs();
        state
    })
}

async fn wait_pause_change(rx: &mut Option<UiPauseReceiver>) -> Result<(u64, bool), ()> {
    let Some(receiver) = rx.as_mut() else {
        return Err(());
    };
    receiver.changed().await
}

fn apply_inline_event(
    state: &mut AppState,
    cfg: &mut InlineConsumerConfig,
    env: &EventEnvelope,
    rendered_lines: &mut usize,
    dirty: &mut bool,
) {
    if let Some(rec) = &mut cfg.recorder
        && let Err(err) = rec.record(env)
    {
        warn!("failed to write run log: {err}");
    }
    state.apply(env);
    if let Some(line) = permanent_event_line(state, env, cfg.no_color) {
        clear_live_block(rendered_lines);
        println!("{line}");
    }
    if matches!(env.event, PlutoEvent::RunFinished { .. }) {
        clear_live_block(rendered_lines);
        print_final_summary(state, cfg);
        *dirty = false;
    } else {
        *dirty = true;
    }
}

fn clear_live_block(rendered_lines: &mut usize) {
    if *rendered_lines == 0 {
        return;
    }
    let mut stdout = io::stdout();
    let _ = write!(stdout, "\r");
    let _ = queue!(stdout, MoveUp(*rendered_lines as u16), Clear(ClearType::FromCursorDown));
    let _ = stdout.flush();
    *rendered_lines = 0;
}

fn redraw_live_block(lines: &[String], rendered_lines: &mut usize) {
    let mut stdout = io::stdout();
    if *rendered_lines > 0 {
        let _ = write!(stdout, "\r");
        let _ = queue!(stdout, MoveUp(*rendered_lines as u16), Clear(ClearType::FromCursorDown));
    }
    for line in lines {
        let _ = writeln!(stdout, "{line}");
    }
    let _ = stdout.flush();
    *rendered_lines = lines.len();
}

/// Builds the height-capped inline progress lines for the current `AppState`.
pub fn build_inline_lines(
    state: &AppState,
    tick: u64,
    elapsed: Duration,
    term_width: u16,
    term_height: u16,
    no_color: bool,
) -> Vec<String> {
    let max_lines = term_height.saturating_sub(4).clamp(4, 12) as usize;
    let max_width = term_width.saturating_sub(1).max(20) as usize;
    let mut out = Vec::with_capacity(max_lines);

    out.push(truncate_visible(
        &format_header_line(state, tick, elapsed, no_color),
        max_width,
    ));

    if let Some(wave_line) = format_active_wave_line(state, no_color)
        && out.len() < max_lines
    {
        out.push(truncate_visible(&wave_line, max_width));
    }

    let slots = max_lines.saturating_sub(out.len());
    if slots == 0 || state.hosts.is_empty() {
        return out;
    }

    let name_w = state
        .hosts
        .keys()
        .map(|n| n.chars().count())
        .max()
        .unwrap_or(0);
    let line_ctx = InlineLineCtx {
        mode: state.mode,
        name_w,
        tick,
        no_color,
    };

    let all_hosts: Vec<&HostView> = state.hosts.values().collect();
    if all_hosts.len() <= slots {
        for host in all_hosts {
            out.push(truncate_visible(&format_host_line(host, &line_ctx), max_width));
        }
        return out;
    }

    let active: Vec<&HostView> = all_hosts
        .iter()
        .copied()
        .filter(|h| is_active_phase(state.mode, h.phase))
        .collect();
    let queued = all_hosts
        .iter()
        .filter(|h| h.phase == HostPhase::Queued)
        .count();

    let host_slots = slots.saturating_sub(1);
    for host in active.iter().take(host_slots) {
        out.push(truncate_visible(&format_host_line(host, &line_ctx), max_width));
    }

    let hidden_active = active.len().saturating_sub(host_slots);
    let summary_note = if hidden_active > 0 && queued > 0 {
        format!("  ... {hidden_active} more active, {queued} queued")
    } else if hidden_active > 0 {
        format!("  ... {hidden_active} more active")
    } else if queued > 0 {
        format!("  ... {queued} queued")
    } else {
        format!("  ... {} hosts total", all_hosts.len())
    };
    out.push(truncate_visible(&colorize(&summary_note, "90", no_color), max_width));

    out
}

fn format_header_line(
    state: &AppState,
    tick: u64,
    elapsed: Duration,
    no_color: bool,
) -> String {
    let spin = colorize(spinner_frame(tick), "36", no_color);
    let mode = match state.mode {
        Some(DeployMode::Diff) => "diff",
        Some(DeployMode::Build) => "build",
        Some(DeployMode::Apply) => "apply",
        Some(DeployMode::Rollback) => "rollback",
        Some(DeployMode::Exec) => "exec",
        Some(DeployMode::Status) => "status",
        Some(DeployMode::Locks) => "locks",
        Some(DeployMode::Replay) => "replay",
        None => "pluto",
    };
    let hive = if state.hive.is_empty() {
        String::new()
    } else {
        format!(" {}", state.hive)
    };
    let done = state
        .hosts
        .values()
        .filter(|h| is_done_phase(state.mode, h.phase))
        .count();
    let active = state
        .hosts
        .values()
        .filter(|h| is_active_phase(state.mode, h.phase))
        .count();
    let err = state
        .hosts
        .values()
        .filter(|h| matches!(h.phase, HostPhase::Failed | HostPhase::RolledBack))
        .count();
    let time = format_elapsed(elapsed.as_millis() as u64);

    let mut parts = vec![
        format!("{spin} {mode}{hive}"),
        format!("done:{done}/{}", state.hosts.len()),
    ];
    if active > 0 {
        parts.push(format!("active:{active}"));
    }
    if err > 0 {
        parts.push(colorize(&format!("err:{err}"), "31", no_color));
    }
    parts.push(colorize(&time, "90", no_color));

    if let Some(auth_host) = state.active_auth_touch_host() {
        parts.push(colorize(&format!("! touch auth: {auth_host}"), "36;1", no_color));
    }

    parts.join("  ")
}

fn format_active_wave_line(state: &AppState, no_color: bool) -> Option<String> {
    if state.mode != Some(DeployMode::Apply) || state.waves.is_empty() {
        return None;
    }
    let active_wave = state
        .waves
        .values()
        .find(|w| matches!(w.status, WaveStatus::Active | WaveStatus::Paused | WaveStatus::Stopping))
        .or_else(|| state.waves.values().last())?;

    let total = state
        .hosts
        .values()
        .filter(|h| h.wave == active_wave.wave && h.phase != HostPhase::Skipped)
        .count();
    let finished = active_wave.ok + active_wave.failed + active_wave.rolled_back;
    let label = if active_wave.wave == 0 {
        "Wave 0 (canary)".to_string()
    } else {
        format!("Wave {}", active_wave.wave)
    };
    let bar = progress_bar(finished, total.max(finished), 12);
    let status = match active_wave.status {
        WaveStatus::Paused => colorize("paused", "33", no_color),
        WaveStatus::Stopping => colorize("stopping", "33", no_color),
        WaveStatus::Stopped => colorize("stopped", "31", no_color),
        _ if total >= finished && total > 0 => format!("{finished}/{total}"),
        _ => format!("{finished} done"),
    };
    Some(format!("  {label:<16} [{bar}] {status}"))
}

struct InlineLineCtx {
    mode: Option<DeployMode>,
    name_w: usize,
    tick: u64,
    no_color: bool,
}

fn format_host_line(host: &HostView, ctx: &InlineLineCtx) -> String {
    let spin = spinner_frame(ctx.tick);
    let is_build = ctx.mode == Some(DeployMode::Build);
    let (icon, phase_label, color) = if host.auth_touch_since.is_some() {
        ("!", "touch auth", "36")
    } else {
        match host.phase {
            HostPhase::Queued => ("o", "queued", "90"),
            HostPhase::Evaluating => (spin, "evaluating", "34"),
            HostPhase::Evaluated => (spin, "evaluated", "34"),
            HostPhase::Building => (spin, "building", "34"),
            HostPhase::BuildingOnTarget => (spin, "building on target", "36"),
            HostPhase::Built if is_build => ("✓", "success", "32"),
            HostPhase::Built => (spin, "built", "36"),
            HostPhase::Pulling => (spin, "copying", "36"),
            HostPhase::Activating => (spin, "activating", "33"),
            HostPhase::Soaking => (spin, "soaking", "35"),
            HostPhase::Checking => (spin, "checking", "35"),
            HostPhase::Finalizing => (spin, "finalizing", "33"),
            HostPhase::Running => (spin, "running", "35"),
            HostPhase::Done if is_build => ("✓", "success", "32"),
            HostPhase::Done => ("✓", "done", "32"),
            HostPhase::Skipped => ("=", "unchanged", "90"),
            HostPhase::RolledBack => ("↩", "rolled back", "33"),
            HostPhase::Failed => ("✗", "failed", "31"),
        }
    };

    let activity = latest_phase_activity(host, ctx.mode);
    let padded_host = format!("{:<width$}", host.name, width = ctx.name_w);
    let host_label = colorize(&padded_host, "1", ctx.no_color);

    if let Some(note) = activity {
        let padded_phase = format!("{phase_label:<10}");
        format!(
            "  {} {}  {}  {}",
            colorize(icon, color, ctx.no_color),
            host_label,
            colorize(&padded_phase, color, ctx.no_color),
            colorize(&note, "90", ctx.no_color),
        )
    } else {
        format!(
            "  {} {}  {}",
            colorize(icon, color, ctx.no_color),
            host_label,
            colorize(phase_label, color, ctx.no_color),
        )
    }
}

fn latest_phase_activity(host: &HostView, mode: Option<DeployMode>) -> Option<String> {
    if is_active_phase(mode, host.phase) {
        for entry in host.logs.iter().rev() {
            if entry.ts < host.last_transition {
                break;
            }
            if let Some(compact) = compact_live_log_line(&entry.line) {
                return Some(compact);
            }
        }
    }

    host.detail
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty() && !d.starts_with("/nix/store/"))
        .map(ToOwned::to_owned)
}

/// Condenses a raw Nix/systemd log line into a readable single-line activity preview.
pub fn compact_live_log_line(raw: &str) -> Option<String> {
    let segment = raw
        .rsplit('\r')
        .find(|s| !s.trim().is_empty())
        .unwrap_or(raw);
    let cleaned = strip_ansi(segment);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || is_noisy_wrapper_line(trimmed) {
        return None;
    }
    let shortened = strip_store_hashes(trimmed);
    let normalized = simplify_nix_copy_line(&shortened);
    let final_str = normalized.trim();
    (!final_str.is_empty()).then(|| final_str.to_string())
}

fn is_noisy_wrapper_line(trimmed: &str) -> bool {
    // Skip bare store-path listings and transient systemd-run accounting lines.
    if trimmed.starts_with("/nix/store/") && !trimmed.contains(' ') {
        return true;
    }
    trimmed.starts_with("Running as unit: pluto-")
        || trimmed.starts_with("Finished with result:")
        || trimmed.starts_with("Main processes terminated")
        || trimmed.starts_with("Service runtime:")
        || trimmed.starts_with("CPU time consumed:")
        || trimmed.starts_with("Memory peak:")
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            for esc in chars.by_ref() {
                if esc == 'm' || esc.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn strip_store_hashes(text: &str) -> String {
    const PREFIX: &str = "/nix/store/";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(PREFIX) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + PREFIX.len()..];
        if after.len() > 33
            && after.as_bytes()[32] == b'-'
            && after.as_bytes()[..32]
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            rest = &after[33..];
        } else {
            out.push_str(PREFIX);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn simplify_nix_copy_line(line: &str) -> String {
    let line = line
        .strip_prefix("copying path ")
        .map(|rest| format!("copying {rest}"))
        .unwrap_or_else(|| line.to_string());
    if let Some(idx) = line.find(" to 'ssh-ng://").or_else(|| line.find(" to 'ssh://")) {
        return line[..idx].to_string();
    }
    line
}

fn permanent_event_line(state: &AppState, env: &EventEnvelope, no_color: bool) -> Option<String> {
    match &env.event {
        PlutoEvent::HostLog { host, stream, line } if state.mode == Some(DeployMode::Exec) => {
            if *stream == LogStream::Stderr {
                Some(format!(
                    "[{}] {}",
                    colorize(host, "1", no_color),
                    colorize(line, "31", no_color)
                ))
            } else {
                Some(format!("[{}] {line}", colorize(host, "1", no_color)))
            }
        }
        _ => None,
    }
}

fn print_final_summary(state: &AppState, cfg: &InlineConsumerConfig) {
    match state.mode {
        Some(DeployMode::Diff) => print!("{}", format_diff_summary(state, cfg.no_color)),
        Some(DeployMode::Build) => print!("{}", format_build_summary(state, cfg.no_color)),
        Some(DeployMode::Status) => print!("{}", format_status_table(state, cfg.no_color)),
        Some(DeployMode::Locks) => print!("{}", format_locks_table(state, cfg.no_color)),
        Some(DeployMode::Exec) => print!("{}", format_exec_summary(state)),
        Some(DeployMode::Apply | DeployMode::Rollback) => {
            print!("{}", format_apply_summary(state, cfg.no_color));
        }
        _ => {}
    }
    if let Some(id) = &cfg.run_id
        && !cfg.is_replay
    {
        println!("\nRun log: pluto replay {id}");
    }
}

fn is_done_phase(mode: Option<DeployMode>, phase: HostPhase) -> bool {
    matches!(phase, HostPhase::Done | HostPhase::Skipped)
        || (mode == Some(DeployMode::Build) && phase == HostPhase::Built)
}

fn is_active_phase(mode: Option<DeployMode>, phase: HostPhase) -> bool {
    !is_done_phase(mode, phase)
        && !matches!(
            phase,
            HostPhase::Queued | HostPhase::RolledBack | HostPhase::Failed
        )
}

fn progress_bar(done: usize, total: usize, width: usize) -> String {
    if total == 0 {
        return " ".repeat(width);
    }
    let filled = (done.min(total) * width) / total;
    let mut s = String::with_capacity(width);
    for idx in 0..width {
        if idx < filled {
            s.push('=');
        } else if idx == filled && done < total {
            s.push('>');
        } else {
            s.push(' ');
        }
    }
    s
}

fn colorize(text: &str, ansi_code: &str, no_color: bool) -> String {
    if no_color {
        text.to_string()
    } else {
        format!("\x1b[{ansi_code}m{text}\x1b[0m")
    }
}

fn truncate_visible(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len());
    let mut visible = 0usize;
    let mut chars = s.chars().peekable();
    let mut truncated = false;

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            out.push(ch);
            for esc in chars.by_ref() {
                out.push(esc);
                if esc == 'm' {
                    break;
                }
            }
            continue;
        }
        if visible >= max_chars {
            truncated = true;
            break;
        }
        out.push(ch);
        visible += 1;
    }

    if truncated && out.contains("\x1b[") {
        out.push_str("\x1b[0m");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn stamp(event: PlutoEvent) -> EventEnvelope {
        EventEnvelope {
            ts: Utc::now(),
            event,
        }
    }

    #[test]
    fn small_fleet_shows_all_hosts_cleanly() {
        let mut state = AppState::default();
        state.apply(&stamp(PlutoEvent::RunStarted {
            run_id: "r1".into(),
            hive: "lab".into(),
            git_rev: "abc".into(),
            mode: DeployMode::Apply,
        }));
        for name in ["vm-1", "vm-2"] {
            state.apply(&stamp(PlutoEvent::HostDiscovered {
                host: name.into(),
                wave: 0,
                arch: "x86_64-linux".into(),
                build_on_target: false,
            }));
        }
        state.apply(&stamp(PlutoEvent::HostPhase {
            host: "vm-1".into(),
            phase: HostPhase::Done,
            detail: None,
        }));
        state.apply(&stamp(PlutoEvent::HostPhase {
            host: "vm-2".into(),
            phase: HostPhase::Activating,
            detail: Some("switch-to-configuration test".into()),
        }));

        let lines = build_inline_lines(&state, 0, Duration::from_secs(4), 100, 30, true);
        assert!(lines.len() <= 5);
        assert!(lines.iter().any(|l| l.contains("vm-1") && l.contains("done")));
        assert!(lines.iter().any(|l| l.contains("vm-2") && l.contains("activating")));
    }

    #[test]
    fn large_fleet_stays_strictly_capped_within_terminal_height() {
        let mut state = AppState::default();
        state.apply(&stamp(PlutoEvent::RunStarted {
            run_id: "big".into(),
            hive: "prod".into(),
            git_rev: "abc".into(),
            mode: DeployMode::Apply,
        }));
        for i in 0..250 {
            let name = format!("node-{i:03}");
            state.apply(&stamp(PlutoEvent::HostDiscovered {
                host: name.clone(),
                wave: i / 50,
                arch: "x86_64-linux".into(),
                build_on_target: false,
            }));
            if i < 20 {
                state.apply(&stamp(PlutoEvent::HostPhase {
                    host: name,
                    phase: HostPhase::Pulling,
                    detail: None,
                }));
            }
        }

        let lines = build_inline_lines(&state, 1, Duration::from_secs(12), 80, 16, true);
        assert!(lines.len() <= 12);
        assert!(lines.iter().all(|l| l.chars().count() <= 79));
        assert!(lines.last().unwrap().contains("more active"));
        assert!(lines.last().unwrap().contains("queued"));
    }

    #[test]
    fn aligns_evaluating_and_build_success_columns_for_long_hostnames() {
        let mut state = AppState::default();
        state.apply(&stamp(PlutoEvent::RunStarted {
            run_id: "r2".into(),
            hive: "lab".into(),
            git_rev: "abc".into(),
            mode: DeployMode::Build,
        }));
        for name in ["web-1", "very-long-hostname-over-18"] {
            state.apply(&stamp(PlutoEvent::HostDiscovered {
                host: name.into(),
                wave: 0,
                arch: "x86_64-linux".into(),
                build_on_target: false,
            }));
            state.apply(&stamp(PlutoEvent::HostPhase {
                host: name.into(),
                phase: HostPhase::Evaluating,
                detail: None,
            }));
        }

        let eval_lines = build_inline_lines(&state, 0, Duration::from_secs(1), 100, 24, true);
        let col_a = eval_lines[1][..eval_lines[1].find("evaluating").unwrap()]
            .chars()
            .count();
        let col_b = eval_lines[2][..eval_lines[2].find("evaluating").unwrap()]
            .chars()
            .count();
        assert_eq!(col_a, col_b);

        state.apply(&stamp(PlutoEvent::HostPhase {
            host: "web-1".into(),
            phase: HostPhase::Built,
            detail: None,
        }));
        let build_lines = build_inline_lines(&state, 1, Duration::from_secs(3), 100, 24, true);
        assert!(build_lines[0].contains("done:1/2"));
        assert!(build_lines[1].contains("very-long-hostname-over-18"));
        assert!(build_lines[2].contains("web-1") && build_lines[2].contains("success"));
        assert!(!build_lines[2].contains("built"));
        let eval_col = build_lines[1][..build_lines[1].find("evaluating").unwrap()]
            .chars()
            .count();
        let ok_col = build_lines[2][..build_lines[2].find("success").unwrap()]
            .chars()
            .count();
        assert_eq!(eval_col, ok_col);
    }

    #[test]
    fn compacts_nix_and_systemd_log_lines_for_live_inline_activity() {
        assert_eq!(
            compact_live_log_line(
                "building '/nix/store/8g6m6b5n3zvbx0p0dn0hqyg55mba0vwx-openssl-3.5.10.drv'..."
            )
            .as_deref(),
            Some("building 'openssl-3.5.10.drv'...")
        );
        assert_eq!(
            compact_live_log_line(
                "copying path '/nix/store/8g6m6b5n3zvbx0p0dn0hqyg55mba0vwx-linux-6.18.65-modules' to 'ssh-ng://root@10.100.0.241'..."
            )
            .as_deref(),
            Some("copying 'linux-6.18.65-modules'")
        );
        assert_eq!(
            compact_live_log_line(
                "  /nix/store/8g6m6b5n3zvbx0p0dn0hqyg55mba0vwx-openssl-3.5.10.drv"
            ),
            None
        );
        assert_eq!(
            compact_live_log_line("Running as unit: pluto-activate-r1-web-01.service"),
            None
        );
        assert_eq!(compact_live_log_line("Service runtime: 2.410s"), None);
        assert_eq!(
            compact_live_log_line("\x1b[32mrestarting the following units: nginx.service\x1b[0m")
                .as_deref(),
            Some("restarting the following units: nginx.service")
        );
    }

    #[test]
    fn shows_current_phase_live_log_and_clears_stale_logs_on_transition() {
        let t0 = Utc::now();
        let t1 = t0 + chrono::Duration::seconds(1);
        let t2 = t0 + chrono::Duration::seconds(2);
        let t3 = t0 + chrono::Duration::seconds(3);

        let mut state = AppState::default();
        state.apply(&EventEnvelope {
            ts: t0,
            event: PlutoEvent::RunStarted {
                run_id: "r3".into(),
                hive: "prod".into(),
                git_rev: "abc".into(),
                mode: DeployMode::Apply,
            },
        });
        state.apply(&EventEnvelope {
            ts: t0,
            event: PlutoEvent::HostDiscovered {
                host: "web-01".into(),
                wave: 1,
                arch: "x86_64-linux".into(),
                build_on_target: false,
            },
        });
        state.apply(&EventEnvelope {
            ts: t0,
            event: PlutoEvent::HostPhase {
                host: "web-01".into(),
                phase: HostPhase::Building,
                detail: None,
            },
        });
        state.apply(&EventEnvelope {
            ts: t1,
            event: PlutoEvent::HostLog {
                host: "web-01".into(),
                stream: LogStream::Stderr,
                line: "building '/nix/store/8g6m6b5n3zvbx0p0dn0hqyg55mba0vwx-nginx-1.30.drv'..."
                    .into(),
            },
        });
        let building_lines = build_inline_lines(&state, 0, Duration::from_secs(2), 100, 24, true);
        assert!(building_lines
            .iter()
            .any(|l| l.contains("building") && l.contains("building 'nginx-1.30.drv'...")));

        state.apply(&EventEnvelope {
            ts: t2,
            event: PlutoEvent::HostPhase {
                host: "web-01".into(),
                phase: HostPhase::Pulling,
                detail: Some("checking target store".into()),
            },
        });
        let copy_start = build_inline_lines(&state, 1, Duration::from_secs(3), 100, 24, true);
        assert!(copy_start
            .iter()
            .any(|l| l.contains("copying") && l.contains("checking target store")));
        assert!(!copy_start.iter().any(|l| l.contains("nginx-1.30.drv")));

        state.apply(&EventEnvelope {
            ts: t3,
            event: PlutoEvent::HostLog {
                host: "web-01".into(),
                stream: LogStream::Stderr,
                line: "copying path '/nix/store/8g6m6b5n3zvbx0p0dn0hqyg55mba0vwx-nginx-1.30' to 'ssh-ng://root@10.0.0.1'...".into(),
            },
        });
        let copying_lines = build_inline_lines(&state, 2, Duration::from_secs(4), 100, 24, true);
        assert!(copying_lines
            .iter()
            .any(|l| l.contains("copying") && l.contains("copying 'nginx-1.30'")));
    }

    #[test]
    fn renders_auto_canary_wave_and_stopping_status_accurately() {
        let mut state = AppState::default();
        state.apply(&stamp(PlutoEvent::RunStarted {
            run_id: "r4".into(),
            hive: "prod".into(),
            git_rev: "abc".into(),
            mode: DeployMode::Apply,
        }));
        for name in ["h1", "h2", "h3"] {
            state.apply(&stamp(PlutoEvent::HostDiscovered {
                host: name.into(),
                wave: 1,
                arch: "x86_64-linux".into(),
                build_on_target: false,
            }));
        }
        state.apply(&stamp(PlutoEvent::HostPhase {
            host: "h3".into(),
            phase: HostPhase::Skipped,
            detail: Some("unchanged".into()),
        }));
        state.apply(&stamp(PlutoEvent::HostWaveAssigned {
            host: "h1".into(),
            wave: 0,
        }));
        state.apply(&stamp(PlutoEvent::WaveState {
            wave: 0,
            status: WaveStatus::Active,
            ok: 1,
            failed: 0,
            rolled_back: 0,
        }));

        let w0_lines = build_inline_lines(&state, 0, Duration::from_secs(2), 100, 24, true);
        assert!(w0_lines.iter().any(|l| l.contains("Wave 0 (canary)") && l.contains("1/1")));

        state.apply(&stamp(PlutoEvent::WaveState {
            wave: 0,
            status: WaveStatus::Completed,
            ok: 1,
            failed: 0,
            rolled_back: 0,
        }));
        state.apply(&stamp(PlutoEvent::WaveState {
            wave: 1,
            status: WaveStatus::Stopping,
            ok: 0,
            failed: 1,
            rolled_back: 0,
        }));

        let stopping_lines = build_inline_lines(&state, 1, Duration::from_secs(4), 100, 24, true);
        assert!(stopping_lines.iter().any(|l| l.contains("Wave 1") && l.contains("stopping")));
    }

    #[tokio::test]
    async fn inline_pause_handle_synchronizes_repeated_pauses_and_exits_cleanly() {
        use crate::events::EventBus;
        use crate::ops::replay::load_run_log;

        let dir = tempfile::TempDir::new().unwrap();
        let recorder = RunRecorder::create_in(dir.path(), "pause-test").unwrap();
        let log_path = recorder.path().to_path_buf();

        let (tx, rx) = EventBus::channel();
        let (pause_handle, pause_rx) = ui_pause_channel();
        let handle = run_inline_consumer(
            rx,
            InlineConsumerConfig {
                no_color: true,
                is_replay: false,
                run_id: Some("pause-test".into()),
                recorder: Some(recorder),
                pause: Some(pause_rx),
            },
        );

        tx.emit(PlutoEvent::HostDiscovered {
            host: "h1".into(),
            wave: 1,
            arch: "x86_64-linux".into(),
            build_on_target: false,
        });
        let guard1 = tokio::time::timeout(Duration::from_secs(2), pause_handle.pause())
            .await
            .unwrap();
        let drained = load_run_log(&log_path).unwrap();
        assert_eq!(drained.len(), 1);

        tx.emit(PlutoEvent::HostPhase {
            host: "h1".into(),
            phase: HostPhase::Evaluated,
            detail: None,
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let while_paused = load_run_log(&log_path).unwrap();
        assert_eq!(while_paused.len(), 1);
        drop(guard1);

        let guard2 = tokio::time::timeout(Duration::from_secs(2), pause_handle.pause())
            .await
            .unwrap();
        let after_resume = load_run_log(&log_path).unwrap();
        assert_eq!(after_resume.len(), 2);
        drop(tx);
        drop(guard2);

        let state = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.hosts["h1"].phase, HostPhase::Evaluated);
    }
}
