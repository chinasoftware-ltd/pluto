use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::config::{CheckConfig, CheckKind, CheckOrigin};
use crate::error::SshError;
use crate::events::{EventSender, PlutoEvent};
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget, shell_quote};

const MAX_CONCURRENT_REMOTE_CHECKS: usize = 6;
const REMOTE_CHECK_SSH_OVERHEAD_SECS: u64 = 5;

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

/// Returns the worst-case runtime in seconds for a single custom check including retries.
pub fn check_worst_case_secs(cfg: &CheckConfig) -> u64 {
    let attempts = u64::from(cfg.retries.max(1));
    let per_attempt = match cfg.origin {
        CheckOrigin::Remote => cfg.timeout_secs.max(1).saturating_add(REMOTE_CHECK_SSH_OVERHEAD_SECS),
        CheckOrigin::Local => cfg.timeout_secs.max(1),
    };
    attempts
        .saturating_mul(per_attempt)
        .saturating_add(attempts.saturating_sub(1))
}

/// Returns the worst-case runtime in seconds for running all `checks` concurrently.
pub fn max_custom_checks_secs(checks: &BTreeMap<String, CheckConfig>) -> u64 {
    let mut remote = Vec::new();
    let mut local_max = 0u64;
    for cfg in checks.values() {
        let secs = check_worst_case_secs(cfg);
        match cfg.origin {
            CheckOrigin::Remote => remote.push(secs),
            CheckOrigin::Local => local_max = local_max.max(secs),
        }
    }
    let remote_bound = if remote.is_empty() {
        0
    } else if remote.len() <= MAX_CONCURRENT_REMOTE_CHECKS {
        remote.iter().copied().max().unwrap_or(0)
    } else {
        let max_d = remote.iter().copied().max().unwrap_or(0);
        let sum = remote.iter().copied().fold(0u64, u64::saturating_add);
        let k = MAX_CONCURRENT_REMOTE_CHECKS as u64;
        sum.saturating_add((k - 1).saturating_mul(max_d)).div_ceil(k)
    };
    remote_bound.max(local_max)
}

/// Runs all custom `deployment.checks` concurrently and emits `HostCheckResult` events.
pub async fn run_custom_checks(
    ssh: &SshClient,
    target: &SshTarget,
    checks: &BTreeMap<String, CheckConfig>,
    events: &EventSender,
) -> Vec<CheckOutcome> {
    if checks.is_empty() {
        return Vec::new();
    }

    let remote_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_REMOTE_CHECKS));
    let mut tasks = JoinSet::new();
    let mut task_info = HashMap::new();

    for (idx, (name, cfg)) in checks.iter().enumerate() {
        let ssh = ssh.clone();
        let target = target.clone();
        let name_owned = name.clone();
        let cfg = cfg.clone();
        let sem = Arc::clone(&remote_sem);

        let abort = tasks.spawn(async move {
            let _permit = if cfg.origin == CheckOrigin::Remote {
                Some(sem.acquire().await.expect("semaphore not closed"))
            } else {
                None
            };
            let outcome = run_single_check_with_retries(&ssh, &target, &name_owned, &cfg).await;
            (idx, outcome)
        });
        task_info.insert(abort.id(), (idx, name.clone()));
    }

    let mut indexed = Vec::with_capacity(checks.len());
    while let Some(res) = tasks.join_next_with_id().await {
        let (idx, outcome) = match res {
            Ok((_, pair)) => pair,
            Err(err) => {
                let (idx, name) = task_info
                    .remove(&err.id())
                    .unwrap_or_else(|| (usize::MAX, "unknown".to_string()));
                (
                    idx,
                    CheckOutcome {
                        name,
                        passed: false,
                        elapsed_ms: 0,
                        message: format!("check task failed: {err}"),
                    },
                )
            }
        };
        emit_check_result(events, &target.name, &outcome);
        indexed.push((idx, outcome));
    }

    indexed.sort_by_key(|(idx, _)| *idx);
    indexed.into_iter().map(|(_, outcome)| outcome).collect()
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
            let secs = timeout.as_secs().max(1);
            let bash_cmd = format!("exec 3<>/dev/tcp/{}/{}", host, port);
            let cmd = format!(
                "timeout -k 1 {secs} bash -c {}",
                shell_quote(&bash_cmd)
            );
            let out = run_remote_check(ssh, target, &cmd, timeout).await?;
            if out.exit_code == 0 {
                Ok(format!("connected to {host}:{port}"))
            } else if matches!(out.exit_code, 124 | 137) {
                Err(format!("TCP connect to {host}:{port} timed out after {secs}s"))
            } else {
                Err(format_remote_err(&out))
            }
        }
        (CheckKind::Systemd, CheckOrigin::Remote) => {
            let secs = timeout.as_secs().max(1);
            let inner = format!("systemctl is-active --quiet {}", shell_quote(&cfg.target));
            let cmd = remote_timeout_wrap(secs, &inner);
            let out = run_remote_check(ssh, target, &cmd, timeout).await?;
            if out.exit_code == 0 {
                Ok(format!("{} active", cfg.target))
            } else if matches!(out.exit_code, 124 | 137) {
                Err(format!("systemd check '{}' timed out after {secs}s", cfg.target))
            } else {
                Err(format!("{} is not active", cfg.target))
            }
        }
        (CheckKind::Systemd, CheckOrigin::Local) => {
            Err("systemd checks must use origin = \"remote\"".to_string())
        }
        (CheckKind::Command, CheckOrigin::Local) => run_local_command(&cfg.target, timeout).await,
        (CheckKind::Command, CheckOrigin::Remote) => {
            let secs = timeout.as_secs().max(1);
            let inner = format!("sh -c {}", shell_quote(&cfg.target));
            let cmd = remote_timeout_wrap(secs, &inner);
            let out = run_remote_check(ssh, target, &cmd, timeout).await?;
            if out.exit_code == 0 {
                Ok("command exited 0".to_string())
            } else if matches!(out.exit_code, 124 | 137) {
                Err(format!("command timed out after {secs}s"))
            } else {
                Err(format_remote_err(&out))
            }
        }
    }
}

fn remote_timeout_wrap(secs: u64, cmd: &str) -> String {
    format!(
        "if command -v timeout >/dev/null 2>&1; then timeout -k 1 {secs} {cmd}; else {cmd}; fi"
    )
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
            timeout: Some(timeout + Duration::from_secs(REMOTE_CHECK_SSH_OVERHEAD_SECS)),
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

    #[test]
    fn computes_concurrent_check_budget_for_local_and_remote_checks() {
        let make = |origin, timeout_secs, retries| CheckConfig {
            kind: CheckKind::Command,
            origin,
            target: "true".to_string(),
            expect_status: 200,
            timeout_secs,
            retries,
        };

        assert_eq!(check_worst_case_secs(&make(CheckOrigin::Remote, 10, 3)), 47);
        assert_eq!(check_worst_case_secs(&make(CheckOrigin::Local, 10, 3)), 32);
        assert_eq!(max_custom_checks_secs(&BTreeMap::new()), 0);

        let mut six_remote = BTreeMap::new();
        for idx in 0..6 {
            six_remote.insert(format!("r{idx}"), make(CheckOrigin::Remote, 10, 3));
        }
        assert_eq!(max_custom_checks_secs(&six_remote), 47);

        let mut seven_remote = six_remote;
        seven_remote.insert("r6".to_string(), make(CheckOrigin::Remote, 10, 3));
        assert_eq!(max_custom_checks_secs(&seven_remote), 94);

        seven_remote.insert("slow-local".to_string(), make(CheckOrigin::Local, 120, 1));
        assert_eq!(max_custom_checks_secs(&seven_remote), 120);
    }

    #[tokio::test]
    async fn run_custom_checks_executes_checks_concurrently_in_sorted_order() {
        use crate::events::EventBus;

        let mut checks = BTreeMap::new();
        for name in ["c-third", "a-first", "b-second"] {
            checks.insert(
                name.to_string(),
                CheckConfig {
                    kind: CheckKind::Command,
                    origin: CheckOrigin::Local,
                    target: "sleep 0.25".to_string(),
                    expect_status: 200,
                    timeout_secs: 5,
                    retries: 1,
                },
            );
        }

        let (tx, mut rx) = EventBus::channel();
        let ssh = SshClient::new(None, None).unwrap();
        let target = SshTarget {
            name: "local".to_string(),
            host: "127.0.0.1".to_string(),
            user: None,
            port: None,
            proxy_jump: None,
            ssh_opts: Vec::new(),
        };

        let started = Instant::now();
        let outcomes = run_custom_checks(&ssh, &target, &checks, &tx).await;
        let elapsed = started.elapsed();

        assert!(elapsed < Duration::from_millis(650), "elapsed: {elapsed:?}");
        assert_eq!(
            outcomes.iter().map(|o| o.name.as_str()).collect::<Vec<_>>(),
            vec!["a-first", "b-second", "c-third"]
        );
        assert!(outcomes.iter().all(|o| o.passed));
        drop(tx);
        let mut emitted = 0usize;
        while rx.recv().await.is_some() {
            emitted += 1;
        }
        assert_eq!(emitted, 3);
    }

    #[tokio::test]
    async fn remote_check_timeout_exit_codes_report_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::TempDir::new().unwrap();
        let script = dir.path().join("fake-ssh-timeout.sh");
        std::fs::write(&script, "#!/bin/sh\nexit 124\n").unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let ssh = SshClient::with_sh_script(script, None).unwrap();
        let target = SshTarget {
            name: "node-1".to_string(),
            host: "127.0.0.1".to_string(),
            user: Some("root".to_string()),
            port: None,
            proxy_jump: None,
            ssh_opts: Vec::new(),
        };

        let systemd_cfg = CheckConfig {
            kind: CheckKind::Systemd,
            origin: CheckOrigin::Remote,
            target: "nginx.service".to_string(),
            expect_status: 200,
            timeout_secs: 7,
            retries: 1,
        };
        let systemd_err = run_single_check_attempt(
            &ssh,
            &target,
            &systemd_cfg,
            Duration::from_secs(systemd_cfg.timeout_secs),
        )
        .await
        .unwrap_err();
        assert!(systemd_err.contains("timed out after 7s"), "got: {systemd_err}");
        assert!(!systemd_err.contains("is not active"), "got: {systemd_err}");

        let cmd_cfg = CheckConfig {
            kind: CheckKind::Command,
            origin: CheckOrigin::Remote,
            target: "sleep 30".to_string(),
            expect_status: 200,
            timeout_secs: 5,
            retries: 1,
        };
        let cmd_err = run_single_check_attempt(
            &ssh,
            &target,
            &cmd_cfg,
            Duration::from_secs(cmd_cfg.timeout_secs),
        )
        .await
        .unwrap_err();
        assert!(cmd_err.contains("command timed out after 5s"), "got: {cmd_err}");
    }
}
