use std::collections::{BTreeMap, BTreeSet};
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::process::Command;

use crate::config::{CheckConfig, CheckKind, CheckOrigin};
use crate::error::SshError;
use crate::events::{EventSender, PlutoEvent};
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget, shell_quote};

/// Pre-activation systemd snapshot used to detect regressions after activation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemdBaseline {
    pub failed_units: BTreeSet<String>,
    pub watch_restarts: BTreeMap<String, u64>,
}

/// Post-activation systemd snapshot used for diffing against `SystemdBaseline`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemdSnapshot {
    pub failed_units: BTreeSet<String>,
    pub watch_states: BTreeMap<String, WatchUnitState>,
}

/// Observed active state and restart counter for one watched systemd unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchUnitState {
    pub active_state: String,
    pub n_restarts: u64,
}

/// Result of running a single health or systemd check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    pub name: String,
    pub passed: bool,
    pub elapsed_ms: u64,
    pub message: String,
}

/// Builds the read-only shell command capturing failed units and `watchUnits` state.
pub fn build_systemd_snapshot_cmd(watch_units: &[String]) -> String {
    let mut parts = vec![
        "echo 'FAILED_BEGIN'".to_string(),
        "systemctl --failed --no-legend --plain --no-pager 2>/dev/null || true".to_string(),
        "echo 'FAILED_END'".to_string(),
        "echo 'WATCH_BEGIN'".to_string(),
    ];
    for unit in watch_units {
        let q = shell_quote(unit);
        parts.push(format!(
            "printf '%s\\t%s\\t%s\\n' {q} \
             \"$(systemctl show -p ActiveState --value {q} 2>/dev/null || echo unknown)\" \
             \"$(systemctl show -p NRestarts --value {q} 2>/dev/null || echo 0)\""
        ));
    }
    parts.push("echo 'WATCH_END'".to_string());
    parts.join("; ")
}

/// Parses the output of `build_systemd_snapshot_cmd` into a `SystemdSnapshot`.
pub fn parse_systemd_snapshot(stdout: &str) -> SystemdSnapshot {
    let mut snapshot = SystemdSnapshot::default();
    let mut section = SnapshotSection::None;

    for line in stdout.lines() {
        match line {
            "FAILED_BEGIN" => section = SnapshotSection::Failed,
            "FAILED_END" | "WATCH_END" => section = SnapshotSection::None,
            "WATCH_BEGIN" => section = SnapshotSection::Watch,
            _ => match section {
                SnapshotSection::Failed => {
                    if let Some(unit) = line.split_whitespace().next() {
                        snapshot.failed_units.insert(unit.to_string());
                    }
                }
                SnapshotSection::Watch => {
                    let mut cols = line.split('\t');
                    if let (Some(unit), Some(state), Some(restarts)) =
                        (cols.next(), cols.next(), cols.next())
                    {
                        let n_restarts = restarts.trim().parse::<u64>().unwrap_or(0);
                        snapshot.watch_states.insert(
                            unit.to_string(),
                            WatchUnitState {
                                active_state: state.trim().to_string(),
                                n_restarts,
                            },
                        );
                    }
                }
                SnapshotSection::None => {}
            },
        }
    }

    snapshot
}

#[derive(Clone, Copy)]
enum SnapshotSection {
    None,
    Failed,
    Watch,
}

/// Converts a `SystemdSnapshot` into a `SystemdBaseline`.
pub fn snapshot_to_baseline(snapshot: &SystemdSnapshot) -> SystemdBaseline {
    let watch_restarts = snapshot
        .watch_states
        .iter()
        .map(|(k, v)| (k.clone(), v.n_restarts))
        .collect();
    SystemdBaseline {
        failed_units: snapshot.failed_units.clone(),
        watch_restarts,
    }
}

/// Captures the pre-activation systemd baseline over SSH.
pub async fn capture_systemd_baseline(
    ssh: &SshClient,
    target: &SshTarget,
    watch_units: &[String],
) -> Result<SystemdBaseline, SshError> {
    let cmd = build_systemd_snapshot_cmd(watch_units);
    let out = ssh
        .run(
            target,
            &cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(20)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await?;
    if out.exit_code != 0 {
        return Err(SshError::CommandFailed {
            host: target.name.clone(),
            code: out.exit_code,
            stderr: out.stderr.trim().to_string(),
        });
    }
    let snapshot = parse_systemd_snapshot(&out.stdout);
    Ok(snapshot_to_baseline(&snapshot))
}

/// Diffs a post-soak systemd snapshot against the pre-flight baseline.
pub fn diff_systemd_state(
    baseline: &SystemdBaseline,
    current: &SystemdSnapshot,
    watch_units: &[String],
    elapsed_ms: u64,
) -> Vec<CheckOutcome> {
    let mut outcomes = Vec::new();
    let new_failed: Vec<String> = current
        .failed_units
        .difference(&baseline.failed_units)
        .cloned()
        .collect();

    if new_failed.is_empty() {
        outcomes.push(CheckOutcome {
            name: "systemd-diff".to_string(),
            passed: true,
            elapsed_ms,
            message: "no new failed units".to_string(),
        });
    } else {
        outcomes.push(CheckOutcome {
            name: "systemd-diff".to_string(),
            passed: false,
            elapsed_ms,
            message: format!("new failed units: {}", new_failed.join(", ")),
        });
    }

    for unit in watch_units {
        let base_restarts = baseline.watch_restarts.get(unit).copied().unwrap_or(0);
        let outcome = match current.watch_states.get(unit) {
            Some(state) if state.active_state == "active" && state.n_restarts == base_restarts => {
                CheckOutcome {
                    name: format!("watch:{unit}"),
                    passed: true,
                    elapsed_ms,
                    message: format!("active (NRestarts={base_restarts})"),
                }
            }
            Some(state) if state.active_state != "active" => CheckOutcome {
                name: format!("watch:{unit}"),
                passed: false,
                elapsed_ms,
                message: format!("state is '{}', expected 'active'", state.active_state),
            },
            Some(state) => CheckOutcome {
                name: format!("watch:{unit}"),
                passed: false,
                elapsed_ms,
                message: format!(
                    "NRestarts increased from {base_restarts} to {}",
                    state.n_restarts
                ),
            },
            None => CheckOutcome {
                name: format!("watch:{unit}"),
                passed: false,
                elapsed_ms,
                message: "unit missing from systemd status".to_string(),
            },
        };
        outcomes.push(outcome);
    }

    outcomes
}

/// Probes systemd after soak and emits `HostCheckResult` events.
pub async fn verify_systemd_post_soak(
    ssh: &SshClient,
    target: &SshTarget,
    baseline: &SystemdBaseline,
    watch_units: &[String],
    events: &EventSender,
) -> Result<Vec<CheckOutcome>, SshError> {
    let started = Instant::now();
    let cmd = build_systemd_snapshot_cmd(watch_units);
    let out = ssh
        .run(
            target,
            &cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(20)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await?;
    if out.exit_code != 0 {
        return Err(SshError::CommandFailed {
            host: target.name.clone(),
            code: out.exit_code,
            stderr: out.stderr.trim().to_string(),
        });
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let snapshot = parse_systemd_snapshot(&out.stdout);
    let outcomes = diff_systemd_state(baseline, &snapshot, watch_units, elapsed_ms);
    for outcome in &outcomes {
        emit_check_result(events, &target.name, outcome);
    }
    Ok(outcomes)
}

/// Runs all custom `deployment.checks` configured for a host and emits `HostCheckResult` events.
pub async fn run_custom_checks(
    ssh: &SshClient,
    target: &SshTarget,
    checks: &BTreeMap<String, CheckConfig>,
    events: &EventSender,
) -> Vec<CheckOutcome> {
    let mut outcomes = Vec::with_capacity(checks.len());
    for (name, cfg) in checks {
        let outcome = run_single_check_with_retries(ssh, target, name, cfg).await;
        emit_check_result(events, &target.name, &outcome);
        outcomes.push(outcome);
    }
    outcomes
}

fn emit_check_result(events: &EventSender, host: &str, outcome: &CheckOutcome) {
    events.emit(PlutoEvent::HostCheckResult {
        host: host.to_string(),
        name: outcome.name.clone(),
        passed: outcome.passed,
        elapsed_ms: outcome.elapsed_ms,
        message: outcome.message.clone(),
    });
}

async fn run_single_check_with_retries(
    ssh: &SshClient,
    target: &SshTarget,
    name: &str,
    cfg: &CheckConfig,
) -> CheckOutcome {
    let attempts = cfg.retries.max(1);
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
    let started = Instant::now();
    let mut last_message = String::new();

    for attempt in 1..=attempts {
        match run_single_check_attempt(ssh, target, cfg, timeout).await {
            Ok(msg) => {
                return CheckOutcome {
                    name: name.to_string(),
                    passed: true,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    message: msg,
                };
            }
            Err(err) => {
                last_message = err;
                if attempt < attempts {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    CheckOutcome {
        name: name.to_string(),
        passed: false,
        elapsed_ms: started.elapsed().as_millis() as u64,
        message: last_message,
    }
}

async fn run_single_check_attempt(
    ssh: &SshClient,
    target: &SshTarget,
    cfg: &CheckConfig,
    timeout: Duration,
) -> Result<String, String> {
    match (cfg.kind, cfg.origin) {
        (CheckKind::Http, CheckOrigin::Local) => {
            let client = reqwest::Client::builder()
                .timeout(timeout)
                .build()
                .map_err(|e| e.to_string())?;
            let resp = client.get(&cfg.target).send().await.map_err(|e| e.to_string())?;
            let status = resp.status().as_u16();
            if status == cfg.expect_status {
                Ok(format!("HTTP {status}"))
            } else {
                Err(format!("HTTP {status}, expected {}", cfg.expect_status))
            }
        }
        (CheckKind::Http, CheckOrigin::Remote) => {
            let cmd = format!(
                "curl -sS -o /dev/null -w '%{{http_code}}' --max-time {} {}",
                timeout.as_secs().max(1),
                shell_quote(&cfg.target)
            );
            let out = run_remote_check(ssh, target, &cmd, timeout).await?;
            if out.exit_code != 0 {
                return Err(format_remote_err(&out));
            }
            let status = out.stdout.trim().parse::<u16>().unwrap_or(0);
            if status == cfg.expect_status {
                Ok(format!("HTTP {status}"))
            } else {
                Err(format!("HTTP {status}, expected {}", cfg.expect_status))
            }
        }
        (CheckKind::Tcp, CheckOrigin::Local) => {
            let (host, port) = parse_tcp_target(&cfg.target)?;
            let addr = format!("{host}:{port}");
            tokio::time::timeout(timeout, TcpStream::connect(&addr))
                .await
                .map_err(|_| format!("TCP connect timed out after {}s", timeout.as_secs()))?
                .map_err(|e| e.to_string())?;
            Ok(format!("connected to {addr}"))
        }
        (CheckKind::Tcp, CheckOrigin::Remote) => {
            let (host, port) = parse_tcp_target(&cfg.target)?;
            let bash_cmd = format!("exec 3<>/dev/tcp/{}/{}", host, port);
            let cmd = format!(
                "timeout {} bash -c {}",
                timeout.as_secs().max(1),
                shell_quote(&bash_cmd)
            );
            let out = run_remote_check(ssh, target, &cmd, timeout).await?;
            if out.exit_code == 0 {
                Ok(format!("connected to {host}:{port}"))
            } else {
                Err(format_remote_err(&out))
            }
        }
        (CheckKind::Systemd, CheckOrigin::Remote) => {
            let cmd = format!("systemctl is-active --quiet {}", shell_quote(&cfg.target));
            let out = run_remote_check(ssh, target, &cmd, timeout).await?;
            if out.exit_code == 0 {
                Ok(format!("{} active", cfg.target))
            } else {
                Err(format!("{} is not active", cfg.target))
            }
        }
        (CheckKind::Systemd, CheckOrigin::Local) => {
            Err("systemd checks must use origin = \"remote\"".to_string())
        }
        (CheckKind::Command, CheckOrigin::Local) => run_local_command(&cfg.target, timeout).await,
        (CheckKind::Command, CheckOrigin::Remote) => {
            let cmd = format!("sh -c {}", shell_quote(&cfg.target));
            let out = run_remote_check(ssh, target, &cmd, timeout).await?;
            if out.exit_code == 0 {
                Ok("command exited 0".to_string())
            } else {
                Err(format_remote_err(&out))
            }
        }
    }
}

async fn run_remote_check(
    ssh: &SshClient,
    target: &SshTarget,
    cmd: &str,
    timeout: Duration,
) -> Result<crate::ssh::SshOutput, String> {
    ssh.run(
        target,
        cmd,
        SshExecOpts {
            mode: SshMode::Multiplexed,
            timeout: Some(timeout + Duration::from_secs(5)),
            stream_logs: false,
            privileged: false,
        },
    )
    .await
    .map_err(|e| e.to_string())
}

async fn run_local_command(script: &str, timeout: Duration) -> Result<String, String> {
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(script)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| format!("command timed out after {}s", timeout.as_secs()))?
        .map_err(|e| e.to_string())?;
    if output.status.success() {
        Ok("command exited 0".to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let code = output.status.code().unwrap_or(1);
        if stderr.is_empty() {
            Err(format!("exited with {code}"))
        } else {
            Err(format!("exit {code}: {stderr}"))
        }
    }
}

fn format_remote_err(out: &crate::ssh::SshOutput) -> String {
    let err = out.stderr.trim();
    if err.is_empty() {
        format!("exited with {}", out.exit_code)
    } else {
        format!("exit {}: {err}", out.exit_code)
    }
}

/// Splits a `host:port` (or `[ipv6]:port`) TCP check target and validates characters.
pub fn parse_tcp_target(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid TCP target '{raw}': expected host:port"))?;
    let host = host.trim_matches(['[', ']']);
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return Err(format!("invalid TCP host in '{raw}'"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid TCP port in '{raw}'"))?;
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_snapshot_and_ignores_preexisting_failures() {
        let pre_out = concat!(
            "FAILED_BEGIN\n",
            "legacy-broken.service loaded failed failed Legacy\n",
            "FAILED_END\n",
            "WATCH_BEGIN\n",
            "api.service\tactive\t2\n",
            "WATCH_END\n",
        );
        let baseline = snapshot_to_baseline(&parse_systemd_snapshot(pre_out));
        assert!(baseline.failed_units.contains("legacy-broken.service"));
        assert_eq!(baseline.watch_restarts.get("api.service"), Some(&2));

        let post_ok = parse_systemd_snapshot(pre_out);
        let ok_res = diff_systemd_state(&baseline, &post_ok, &["api.service".to_string()], 15);
        assert!(ok_res.iter().all(|c| c.passed));
    }

    #[test]
    fn catches_new_failed_unit_restart_and_inactive_watch_unit() {
        let baseline = SystemdBaseline {
            failed_units: BTreeSet::from(["preexisting.service".to_string()]),
            watch_restarts: BTreeMap::from([
                ("restarted.service".to_string(), 0),
                ("stopped.service".to_string(), 0),
            ]),
        };

        let post = parse_systemd_snapshot(concat!(
            "FAILED_BEGIN\n",
            "preexisting.service loaded failed failed Old\n",
            "brand-new.service loaded failed failed New\n",
            "FAILED_END\n",
            "WATCH_BEGIN\n",
            "restarted.service\tactive\t1\n",
            "stopped.service\tinactive\t0\n",
            "WATCH_END\n",
        ));

        let res = diff_systemd_state(
            &baseline,
            &post,
            &[
                "restarted.service".to_string(),
                "stopped.service".to_string(),
            ],
            20,
        );
        assert_eq!(res.len(), 3);
        assert!(!res[0].passed);
        assert!(res[0].message.contains("brand-new.service"));
        assert!(!res[0].message.contains("preexisting.service"));
        assert!(!res[1].passed);
        assert!(res[1].message.contains("NRestarts increased"));
        assert!(!res[2].passed);
        assert!(res[2].message.contains("inactive"));
    }

    #[test]
    fn parses_valid_and_invalid_tcp_targets() {
        assert_eq!(
            parse_tcp_target("127.0.0.1:8080").unwrap(),
            ("127.0.0.1".to_string(), 8080)
        );
        assert_eq!(
            parse_tcp_target("[::1]:443").unwrap(),
            ("::1".to_string(), 443)
        );
        assert!(parse_tcp_target("missing-port").is_err());
        assert!(parse_tcp_target("127.0.0.1;rm:80").is_err());
        assert!(parse_tcp_target("127.0.0.1:99999").is_err());
    }
}
