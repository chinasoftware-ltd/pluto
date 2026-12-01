use std::collections::BTreeMap;
use std::fmt::Write;

use tokio::task::JoinHandle;
use tracing::warn;

use crate::cli::OutputMode;
use crate::events::{
    AppState, DeployMode, EventEnvelope, EventReceiver, HostPhase, HostView, LogStream,
    PlutoEvent, RunRecorder, WaveStatus,
};

/// Spawns the event consumer task that records, reduces, and renders run events.
pub fn run_event_consumer(
    mut rx: EventReceiver,
    mode: OutputMode,
    no_color: bool,
    mut recorder: Option<RunRecorder>,
) -> JoinHandle<AppState> {
    tokio::spawn(async move {
        let mut state = AppState::default();
        while let Some(env) = rx.recv().await {
            if let Some(rec) = &mut recorder
                && let Err(err) = rec.record(&env)
            {
                warn!("failed to write run log: {err}");
            }
            state.apply(&env);
            render_streaming_event(&state, &env, mode, no_color);
        }
        state.dropped_logs = rx.dropped_logs();
        state
    })
}

fn render_streaming_event(state: &AppState, env: &EventEnvelope, mode: OutputMode, no_color: bool) {
    if mode == OutputMode::Json {
        if let Ok(line) = serde_json::to_string(env) {
            println!("{line}");
        }
        return;
    }

    match &env.event {
        PlutoEvent::AuthTouchRequired { host, .. } => {
            eprintln!("Touch auth required: {host}");
        }
        PlutoEvent::HostLog { host, stream, line } if state.mode == Some(DeployMode::Exec) => {
            if *stream == LogStream::Stderr {
                eprintln!("[{host}] {line}");
            } else {
                println!("[{host}] {line}");
            }
        }
        PlutoEvent::HostPhase {
            host,
            phase: HostPhase::Failed,
            detail,
        } if state.mode == Some(DeployMode::Exec) => {
            let reason = detail.as_deref().unwrap_or("failed");
            eprintln!("[{host}] {reason}");
        }
        PlutoEvent::HostPhase {
            host,
            phase,
            detail,
        } if matches!(state.mode, Some(DeployMode::Apply | DeployMode::Rollback))
            && is_deploy_headline_phase(*phase) =>
        {
            match detail.as_deref() {
                Some(d) if !d.is_empty() => println!("[{host}] {phase:?}: {d}"),
                _ => println!("[{host}] {phase:?}"),
            }
        }
        PlutoEvent::HostCheckResult {
            host,
            name,
            passed: false,
            message,
            ..
        } if matches!(
            state.mode,
            Some(DeployMode::Apply | DeployMode::Rollback | DeployMode::Status)
        ) =>
        {
            eprintln!("[{host}] check '{name}' failed: {message}");
        }
        PlutoEvent::WaveState {
            wave,
            status,
            ok,
            failed,
            rolled_back,
        } if state.mode == Some(DeployMode::Apply)
            && *status != WaveStatus::Pending =>
        {
            println!(
                "Wave {wave} {:?} (ok:{ok} failed:{failed} rolled_back:{rolled_back})",
                status
            );
        }
        PlutoEvent::RunFinished { .. } => match state.mode {
            Some(DeployMode::Plan) => print!("{}", format_plan_summary(state, no_color)),
            Some(DeployMode::Status) => print!("{}", format_status_table(state, no_color)),
            Some(DeployMode::Locks) => print!("{}", format_locks_table(state, no_color)),
            Some(DeployMode::Exec) => print!("{}", format_exec_summary(state)),
            Some(DeployMode::Apply | DeployMode::Rollback) => {
                print!("{}", format_apply_summary(state, no_color));
            }
            _ => {}
        },
        _ => {}
    }
}

/// Formats a human-readable fleet status table from reduced `AppState`.
pub fn format_status_table(state: &AppState, no_color: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Hive: {} ({} hosts)", state.hive, state.hosts.len());
    if state.hosts.is_empty() {
        let _ = writeln!(out, "No hosts matched the selector.");
        return out;
    }

    let has_checks = state.hosts.values().any(|h| !h.checks.is_empty());
    if has_checks {
        let rows: Vec<[String; 9]> = state
            .hosts
            .values()
            .map(|h| status_row_with_checks(h, no_color))
            .collect();
        let headers = [
            "Host",
            "Latency",
            "Gen",
            "Age",
            "Rev",
            "Reboot",
            "Failed",
            "Checks",
            "Lock / Error",
        ];
        render_table(&mut out, &headers, &rows);
    } else {
        let rows: Vec<[String; 8]> = state
            .hosts
            .values()
            .map(|h| status_row(h, no_color))
            .collect();
        let headers = [
            "Host",
            "Latency",
            "Gen",
            "Age",
            "Rev",
            "Reboot",
            "Failed",
            "Lock / Error",
        ];
        render_table(&mut out, &headers, &rows);
    }
    out
}

fn status_row_with_checks(host: &HostView, no_color: bool) -> [String; 9] {
    let base = status_row(host, no_color);
    let checks_cell = format_checks_cell(host, no_color);
    let mut note = base[7].clone();
    let failed_names: Vec<&str> = host
        .checks
        .iter()
        .filter(|c| !c.passed)
        .map(|c| c.name.as_str())
        .collect();
    if !failed_names.is_empty() {
        let err_label = format!("failed checks: {}", failed_names.join(","));
        note = if note == "-" {
            err_label
        } else {
            format!("{note}; {err_label}")
        };
    }
    [
        base[0].clone(),
        base[1].clone(),
        base[2].clone(),
        base[3].clone(),
        base[4].clone(),
        base[5].clone(),
        base[6].clone(),
        checks_cell,
        note,
    ]
}

fn format_checks_cell(host: &HostView, no_color: bool) -> String {
    if host.checks.is_empty() {
        return "-".to_string();
    }
    let passed = host.checks.iter().filter(|c| c.passed).count();
    let label = format!("{passed}/{}", host.checks.len());
    if passed == host.checks.len() {
        colorize(&label, "32", no_color)
    } else {
        colorize(&label, "31", no_color)
    }
}

fn status_row(host: &HostView, no_color: bool) -> [String; 8] {
    let Some(st) = &host.status else {
        return [
            host.name.clone(),
            "-".into(),
            "-".into(),
            "-".into(),
            "-".into(),
            "-".into(),
            "-".into(),
            host.detail.clone().unwrap_or_else(|| "pending".into()),
        ];
    };

    if !st.reachable {
        return [
            host.name.clone(),
            "err".into(),
            "-".into(),
            "-".into(),
            "-".into(),
            "-".into(),
            "-".into(),
            st.error.clone().unwrap_or_else(|| "unreachable".into()),
        ];
    }

    let latency = st
        .latency_ms
        .map(|ms| format!("{ms}ms"))
        .unwrap_or_else(|| "-".into());
    let generation = st
        .generation
        .map(|g| g.to_string())
        .unwrap_or_else(|| "-".into());
    let age = st
        .generation_age_secs
        .map(format_age)
        .unwrap_or_else(|| "-".into());
    let rev = st.git_rev.clone().unwrap_or_else(|| "-".into());
    let reboot = match st.reboot_required {
        Some(true) => colorize("yes", "33", no_color),
        Some(false) => "no".into(),
        None => "-".into(),
    };
    let failed = if st.failed_units.is_empty() {
        "0".into()
    } else {
        let label = format!("{} ({})", st.failed_units.len(), st.failed_units.join(","));
        colorize(&label, "31", no_color)
    };
    let note = st
        .lock
        .as_ref()
        .map(|l| format!("locked by {} ({})", l.engineer, l.run_id))
        .unwrap_or_else(|| "-".into());

    [host.name.clone(), latency, generation, age, rev, reboot, failed, note]
}

/// Formats a human-readable host lock table from reduced `AppState`.
pub fn format_locks_table(state: &AppState, no_color: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Hive: {} ({} hosts)", state.hive, state.hosts.len());
    if state.hosts.is_empty() {
        let _ = writeln!(out, "No hosts matched the selector.");
        return out;
    }

    let mut rows = Vec::new();
    for host in state.hosts.values() {
        let status_label = match host.phase {
            HostPhase::Failed => colorize("error", "31", no_color),
            _ => host.detail.clone().unwrap_or_else(|| "unlocked".into()),
        };
        let (engineer, rev, run_id, since) = match &host.lock_holder {
            Some(lock) => (
                lock.engineer.clone(),
                lock.git_rev.clone(),
                lock.run_id.clone(),
                lock.started_at.format("%Y-%m-%d %H:%M:%SZ").to_string(),
            ),
            None => ("-".into(), "-".into(), "-".into(), "-".into()),
        };
        let detail = if host.phase == HostPhase::Failed {
            host.detail.clone().unwrap_or_else(|| "-".into())
        } else {
            host.logs
                .back()
                .map(|l| l.line.clone())
                .unwrap_or_else(|| "-".into())
        };
        rows.push([
            host.name.clone(),
            status_label,
            engineer,
            rev,
            run_id,
            since,
            detail,
        ]);
    }

    let headers = ["Host", "State", "Engineer", "Rev", "Run ID", "Started", "Detail"];
    render_table(&mut out, &headers, &rows);
    out
}

fn is_deploy_headline_phase(phase: HostPhase) -> bool {
    matches!(
        phase,
        HostPhase::Skipped
            | HostPhase::Building
            | HostPhase::BuildingOnTarget
            | HostPhase::Built
            | HostPhase::Pulling
            | HostPhase::Activating
            | HostPhase::Soaking
            | HostPhase::Checking
            | HostPhase::Finalizing
            | HostPhase::Done
            | HostPhase::RolledBack
            | HostPhase::Failed
    )
}

/// Identical host diffs grouped together for compact plan output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffGroup {
    pub hosts: Vec<String>,
    pub reboot_required: bool,
    pub summary: String,
    pub raw_diff: String,
}

/// Groups hosts with identical `(reboot_required, summary, raw_diff)` values.
pub fn group_host_diffs(state: &AppState) -> Vec<DiffGroup> {
    let mut grouped: BTreeMap<(bool, &str, &str), Vec<String>> = BTreeMap::new();
    for host in state.hosts.values() {
        if let Some(diff) = &host.diff {
            grouped
                .entry((diff.reboot_required, diff.summary.as_str(), diff.raw_diff.as_str()))
                .or_default()
                .push(host.name.clone());
        }
    }

    let mut groups: Vec<DiffGroup> = grouped
        .into_iter()
        .map(|((reboot_required, summary, raw_diff), hosts)| DiffGroup {
            hosts,
            reboot_required,
            summary: summary.to_string(),
            raw_diff: raw_diff.to_string(),
        })
        .collect();
    groups.sort_by(|a, b| a.hosts.first().cmp(&b.hosts.first()));
    groups
}

/// Formats grouped `pluto plan` diffs, unchanged skips, and host failures.
pub fn format_plan_summary(state: &AppState, no_color: bool) -> String {
    let mut out = String::new();
    let total = state.hosts.len();
    let changed_groups = group_host_diffs(state);
    let unchanged: Vec<&str> = state
        .hosts
        .values()
        .filter(|h| h.phase == HostPhase::Skipped)
        .map(|h| h.name.as_str())
        .collect();
    let failed: Vec<&HostView> = state
        .hosts
        .values()
        .filter(|h| h.phase == HostPhase::Failed)
        .collect();
    let changed_count = state.hosts.values().filter(|h| h.diff.is_some()).count();

    let _ = writeln!(
        out,
        "Plan for {} ({} total: {} to update, {} unchanged, {} failed):",
        state.hive,
        total,
        changed_count,
        unchanged.len(),
        failed.len()
    );

    if total == 0 {
        let _ = writeln!(out, "No hosts matched the selector.");
        return out;
    }

    if !unchanged.is_empty() {
        let _ = writeln!(
            out,
            "\nUnchanged ({}): {}",
            unchanged.len(),
            unchanged.join(", ")
        );
    }

    for group in &changed_groups {
        let reboot_badge = if group.reboot_required {
            format!(" {}", colorize("(reboot required)", "33", no_color))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "\n[{}] ({} host{}){}: {}",
            group.hosts.join(", "),
            group.hosts.len(),
            if group.hosts.len() == 1 { "" } else { "s" },
            reboot_badge,
            group.summary
        );
        for line in group.raw_diff.lines() {
            let colored = if line.starts_with("+ ") {
                colorize(line, "32", no_color)
            } else if line.starts_with("- ") {
                colorize(line, "31", no_color)
            } else if line.starts_with("~ ") {
                colorize(line, "33", no_color)
            } else {
                line.to_string()
            };
            let _ = writeln!(out, "  {colored}");
        }
    }

    if !failed.is_empty() {
        let _ = writeln!(out, "\nFailed ({}):", failed.len());
        for host in failed {
            let reason = host.detail.as_deref().unwrap_or("failed");
            let _ = writeln!(
                out,
                "  {}: {}",
                colorize(&host.name, "31", no_color),
                sanitize_table_cell(reason)
            );
        }
    }

    out
}

/// Formats a summary table for `apply` and `rollback` runs.
pub fn format_apply_summary(state: &AppState, no_color: bool) -> String {
    let mut out = String::new();
    let mode_label = match state.mode {
        Some(DeployMode::Rollback) => "Rollback",
        _ => "Apply",
    };
    let ms = state.duration_ms.unwrap_or(0);
    let _ = writeln!(out, "{mode_label} summary ({} hosts, {ms}ms):", state.hosts.len());
    if state.hosts.is_empty() {
        let _ = writeln!(out, "No hosts matched the selector.");
        return out;
    }

    let rows: Vec<[String; 5]> = state
        .hosts
        .values()
        .map(|h| apply_summary_row(h, no_color))
        .collect();
    let headers = ["Host", "Outcome", "Checks", "Reboot", "Detail"];
    render_table(&mut out, &headers, &rows);
    out
}

fn apply_summary_row(host: &HostView, no_color: bool) -> [String; 5] {
    let outcome = match host.phase {
        HostPhase::Done => colorize("done", "32", no_color),
        HostPhase::Skipped => colorize("skipped", "36", no_color),
        HostPhase::RolledBack => colorize("rolled back", "33", no_color),
        HostPhase::Failed => colorize("failed", "31", no_color),
        other => format!("{other:?}"),
    };
    let checks = if host.checks.is_empty() {
        "-".to_string()
    } else {
        let passed = host.checks.iter().filter(|c| c.passed).count();
        format!("{passed}/{}", host.checks.len())
    };
    let reboot = if host.detail.as_deref() == Some("reboot required") {
        colorize("yes", "33", no_color)
    } else {
        "no".to_string()
    };
    let detail = host
        .detail
        .as_deref()
        .map(sanitize_table_cell)
        .unwrap_or_else(|| "-".to_string());
    [host.name.clone(), outcome, checks, reboot, detail]
}

fn sanitize_table_cell(raw: &str) -> String {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    const MAX_LEN: usize = 100;
    if collapsed.chars().count() <= MAX_LEN {
        collapsed
    } else {
        let truncated: String = collapsed.chars().take(MAX_LEN - 3).collect();
        format!("{truncated}...")
    }
}

fn format_exec_summary(state: &AppState) -> String {
    let total = state.hosts.len();
    let failed = state
        .hosts
        .values()
        .filter(|h| h.phase == HostPhase::Failed)
        .count();
    let ok = total.saturating_sub(failed);
    let ms = state.duration_ms.unwrap_or(0);
    format!("Exec finished: {ok}/{total} ok, {failed} failed ({ms}ms)\n")
}

/// Formats a duration in seconds as a compact human-readable age string.
pub fn format_age(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

fn colorize(text: &str, ansi_code: &str, no_color: bool) -> String {
    if no_color {
        text.to_string()
    } else {
        format!("\x1b[{ansi_code}m{text}\x1b[0m")
    }
}

fn render_table<const N: usize>(out: &mut String, headers: &[&str; N], rows: &[[String; N]]) {
    let mut widths = [0usize; N];
    for (idx, header) in headers.iter().enumerate() {
        widths[idx] = header.len();
    }
    for row in rows {
        for (idx, cell) in row.iter().enumerate() {
            widths[idx] = widths[idx].max(visible_len(cell));
        }
    }

    write_row(out, &headers.map(str::to_string), &widths);
    for row in rows {
        write_row(out, row, &widths);
    }
}

fn write_row<const N: usize>(out: &mut String, row: &[String; N], widths: &[usize; N]) {
    for (idx, cell) in row.iter().enumerate() {
        if idx > 0 {
            out.push_str("  ");
        }
        out.push_str(cell);
        let pad = widths[idx].saturating_sub(visible_len(cell));
        if idx + 1 < N {
            for _ in 0..pad {
                out.push(' ');
            }
        }
    }
    out.push('\n');
}

fn visible_len(s: &str) -> usize {
    let mut len = 0usize;
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            for esc in chars.by_ref() {
                if esc == 'm' {
                    break;
                }
            }
        } else {
            len += 1;
        }
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use crate::events::{HostStatusReport, LockInfo};

    #[test]
    fn formats_compact_ages() {
        assert_eq!(format_age(45), "45s");
        assert_eq!(format_age(125), "2m");
        assert_eq!(format_age(7300), "2h");
        assert_eq!(format_age(172_900), "2d");
    }

    #[test]
    fn formats_status_and_locks_tables() {
        let mut state = AppState {
            hive: "office-edge".to_string(),
            ..AppState::default()
        };
        let now = Utc::now();
        state.apply(&EventEnvelope {
            ts: now,
            event: PlutoEvent::HostDiscovered {
                host: "nuc-01".to_string(),
                wave: 0,
                arch: "x86_64-linux".to_string(),
                build_on_target: false,
            },
        });
        state.apply(&EventEnvelope {
            ts: now,
            event: PlutoEvent::HostStatus {
                host: "nuc-01".to_string(),
                status: Box::new(HostStatusReport {
                    reachable: true,
                    latency_ms: Some(12),
                    generation: Some(42),
                    generation_age_secs: Some(7200),
                    current_system: Some("/nix/store/sys".to_string()),
                    git_rev: Some("a1b2c3d".to_string()),
                    reboot_required: Some(true),
                    failed_units: vec!["api.service".to_string()],
                    lock: Some(LockInfo {
                        engineer: "alice".to_string(),
                        git_rev: "a1b2c3d".to_string(),
                        run_id: "run-7".to_string(),
                        started_at: now,
                    }),
                    error: None,
                }),
            },
        });

        let table = format_status_table(&state, true);
        assert!(table.contains("Hive: office-edge (1 hosts)"));
        assert!(table.contains("nuc-01"));
        assert!(table.contains("12ms"));
        assert!(table.contains("42"));
        assert!(table.contains("2h"));
        assert!(table.contains("a1b2c3d"));
        assert!(table.contains("yes"));
        assert!(table.contains("1 (api.service)"));
        assert!(table.contains("locked by alice (run-7)"));

        let lock_table = format_locks_table(&state, true);
        assert!(lock_table.contains("alice"));
        assert!(lock_table.contains("run-7"));
    }

    #[test]
    fn formats_apply_summary_table() {
        let mut state = AppState {
            mode: Some(DeployMode::Apply),
            duration_ms: Some(1500),
            ..AppState::default()
        };
        let now = Utc::now();
        state.apply(&EventEnvelope {
            ts: now,
            event: PlutoEvent::HostDiscovered {
                host: "vm-01".to_string(),
                wave: 0,
                arch: "x86_64-linux".to_string(),
                build_on_target: false,
            },
        });
        state.apply(&EventEnvelope {
            ts: now,
            event: PlutoEvent::HostCheckResult {
                host: "vm-01".to_string(),
                name: "fresh-ssh".to_string(),
                passed: true,
                elapsed_ms: 40,
                message: "ok".to_string(),
            },
        });
        state.apply(&EventEnvelope {
            ts: now,
            event: PlutoEvent::HostPhase {
                host: "vm-01".to_string(),
                phase: HostPhase::Done,
                detail: Some("reboot required".to_string()),
            },
        });

        let summary = format_apply_summary(&state, true);
        assert!(summary.contains("Apply summary (1 hosts, 1500ms)"));
        assert!(summary.contains("vm-01"));
        assert!(summary.contains("done"));
        assert!(summary.contains("1/1"));
        assert!(summary.contains("yes"));
        assert!(!sanitize_table_cell("line1\nline2\tline3").contains('\n'));
        assert!(sanitize_table_cell(&"a".repeat(120)).ends_with("..."));
    }

    #[test]
    fn formats_status_table_with_checks_column() {
        let mut state = AppState {
            hive: "lab".to_string(),
            mode: Some(DeployMode::Status),
            ..AppState::default()
        };
        let now = Utc::now();
        state.apply(&EventEnvelope {
            ts: now,
            event: PlutoEvent::HostDiscovered {
                host: "vm-01".to_string(),
                wave: 0,
                arch: "x86_64-linux".to_string(),
                build_on_target: false,
            },
        });
        state.apply(&EventEnvelope {
            ts: now,
            event: PlutoEvent::HostStatus {
                host: "vm-01".to_string(),
                status: Box::new(HostStatusReport {
                    reachable: true,
                    latency_ms: Some(9),
                    generation: Some(3),
                    generation_age_secs: Some(30),
                    reboot_required: Some(false),
                    ..HostStatusReport::default()
                }),
            },
        });
        state.apply(&EventEnvelope {
            ts: now,
            event: PlutoEvent::HostCheckResult {
                host: "vm-01".to_string(),
                name: "http-health".to_string(),
                passed: false,
                elapsed_ms: 15,
                message: "503".to_string(),
            },
        });
        state.apply(&EventEnvelope {
            ts: now,
            event: PlutoEvent::HostCheckResult {
                host: "vm-01".to_string(),
                name: "marker".to_string(),
                passed: true,
                elapsed_ms: 4,
                message: "ok".to_string(),
            },
        });

        let table = format_status_table(&state, true);
        assert!(table.contains("Checks"));
        assert!(table.contains("1/2"));
        assert!(table.contains("failed checks: http-health"));
    }

    #[test]
    fn formats_plan_summary_with_grouped_diffs_and_unchanged() {
        let mut state = AppState {
            hive: "lab".to_string(),
            mode: Some(DeployMode::Plan),
            ..AppState::default()
        };
        let now = Utc::now();
        for host in ["h1", "h2", "h3"] {
            state.apply(&EventEnvelope {
                ts: now,
                event: PlutoEvent::HostDiscovered {
                    host: host.to_string(),
                    wave: 0,
                    arch: "x86_64-linux".to_string(),
                    build_on_target: false,
                },
            });
        }
        state.apply(&EventEnvelope {
            ts: now,
            event: PlutoEvent::HostPhase {
                host: "h3".to_string(),
                phase: HostPhase::Skipped,
                detail: Some("unchanged".to_string()),
            },
        });
        for host in ["h1", "h2"] {
            state.apply(&EventEnvelope {
                ts: now,
                event: PlutoEvent::HostDiff {
                    host: host.to_string(),
                    reboot_required: true,
                    summary: "+1 -0 ~0 pkgs".to_string(),
                    raw_diff: "~ kernel\n+ jq 1.7".to_string(),
                },
            });
        }

        let groups = group_host_diffs(&state);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].hosts, vec!["h1", "h2"]);

        let plan = format_plan_summary(&state, true);
        assert!(plan.contains("3 total: 2 to update, 1 unchanged, 0 failed"));
        assert!(plan.contains("Unchanged (1): h3"));
        assert!(plan.contains("[h1, h2] (2 hosts) (reboot required): +1 -0 ~0 pkgs"));
        assert!(plan.contains("  + jq 1.7"));
    }
}
