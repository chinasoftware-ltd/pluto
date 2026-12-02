use std::io::{self, Write};
use std::time::{Duration, Instant};

use crossterm::cursor::MoveUp;
use crossterm::queue;
use crossterm::terminal::{Clear, ClearType};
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

/// Configuration for the height-capped inline terminal renderer.
pub struct InlineConsumerConfig {
    pub no_color: bool,
    pub is_replay: bool,
    pub run_id: Option<String>,
    pub recorder: Option<RunRecorder>,
}

/// Spawns the uncluttered inline live progress consumer for interactive terminals.
pub fn run_inline_consumer(mut rx: EventReceiver, mut cfg: InlineConsumerConfig) -> JoinHandle<AppState> {
    tokio::spawn(async move {
        let mut state = AppState::default();
        let started = Instant::now();
        let mut tick = 0u64;
        let mut rendered_lines = 0usize;
        let mut ticker = tokio::time::interval(Duration::from_millis(100));
        let mut dirty = false;

        loop {
            tokio::select! {
                maybe_env = rx.recv() => match maybe_env {
                    Some(env) => {
                        if let Some(rec) = &mut cfg.recorder
                            && let Err(err) = rec.record(&env)
                        {
                            warn!("failed to write run log: {err}");
                        }
                        state.apply(&env);
                        if let Some(line) = permanent_event_line(&state, &env, cfg.no_color) {
                            clear_live_block(&mut rendered_lines);
                            println!("{line}");
                        }
                        if matches!(env.event, PlutoEvent::RunFinished { .. }) {
                            clear_live_block(&mut rendered_lines);
                            print_final_summary(&state, &cfg);
                            dirty = false;
                        } else {
                            dirty = true;
                        }
                    }
                    None => break,
                },
                _ = ticker.tick() => {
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
        .find(|w| matches!(w.status, WaveStatus::Active | WaveStatus::Paused))
        .or_else(|| state.waves.values().last())?;

    let total = state
        .hosts
        .values()
        .filter(|h| h.wave == active_wave.wave)
        .count();
    let finished = active_wave.ok + active_wave.failed + active_wave.rolled_back;
    let label = if active_wave.wave == 0 {
        "Wave 0 (canary)".to_string()
    } else {
        format!("Wave {}", active_wave.wave)
    };
    let bar = progress_bar(finished, total, 12);
    let status = match active_wave.status {
        WaveStatus::Paused => colorize("paused", "33", no_color),
        WaveStatus::CircuitBreakerTripped => colorize("circuit breaker tripped", "31", no_color),
        _ => format!("{finished}/{total}"),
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
            HostPhase::Pulling => (spin, "pulling", "36"),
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

    let detail = host
        .detail
        .as_deref()
        .filter(|d| !d.is_empty() && !d.starts_with("/nix/store/"))
        .map(|d| format!("  {}", colorize(d, "90", ctx.no_color)))
        .unwrap_or_default();

    let padded = format!("{:<width$}", host.name, width = ctx.name_w);
    let host_label = colorize(&padded, "1", ctx.no_color);
    format!(
        "  {} {}  {}{}",
        colorize(icon, color, ctx.no_color),
        host_label,
        colorize(phase_label, color, ctx.no_color),
        detail
    )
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
}
