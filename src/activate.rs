use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use tokio::time::sleep;

use crate::checks::{
    CheckOutcome, SystemdBaseline, capture_systemd_baseline, parse_systemd_snapshot,
    run_custom_checks, snapshot_to_baseline, verify_systemd_post_soak,
};
use crate::cli::ApplyAction;
use crate::config::{CheckConfig, MagicRollbackConfig};
use crate::error::ActivateError;
use crate::events::{EventSender, HostPhase, LockInfo, LogStream, PlutoEvent};
use crate::ops::locks::REMOTE_LOCK_PATH;
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget, shell_quote};

/// Minimum free space required on `/boot` in KiB before committing boot entries.
pub const MIN_BOOT_FREE_KIB: u64 = 16_384;

const SYSTEM_PROFILE: &str = "/nix/var/nix/profiles/system";
const WATCHDOG_PATH_ENV: &str =
    "/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/run/wrappers/bin:/sbin:/bin:/usr/sbin:/usr/bin";

/// Parameters required to activate a NixOS system closure on one target host.
#[derive(Debug, Clone)]
pub struct ActivateRequest {
    pub host_name: String,
    pub target: SshTarget,
    pub new_system: String,
    pub action: ApplyAction,
    pub rollback_cfg: MagicRollbackConfig,
    pub no_rollback: bool,
    pub watch_units: Vec<String>,
    pub checks: BTreeMap<String, CheckConfig>,
    pub lock_info: LockInfo,
    pub run_id: String,
}

/// Final outcome of activating a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivateStatus {
    Committed,
    RolledBack,
}

/// Result returned by `activate_host`.
#[derive(Debug, Clone)]
pub struct ActivateOutcome {
    pub status: ActivateStatus,
    pub previous_system: String,
    pub reboot_required: bool,
    pub detail: Option<String>,
}

/// Pre-flight data collected before modifying a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightInfo {
    pub current_system: String,
    pub profile_system: String,
    pub boot_avail_kib: u64,
    pub baseline: SystemdBaseline,
}

/// Sanitizes an arbitrary identifier into a safe systemd unit and path suffix.
pub fn sanitize_tx_id(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    if sanitized.is_empty() {
        "tx".to_string()
    } else {
        sanitized
    }
}

/// Computes the transient activation unit timeout so it finishes before the watchdog fires.
pub fn compute_activate_timeout(confirm_timeout_secs: u64) -> u64 {
    confirm_timeout_secs.saturating_sub(5).max(15)
}

/// Builds the remote pre-flight inspection script.
pub fn build_preflight_cmd(watch_units: &[String]) -> String {
    let mut parts = vec![
        "echo \"CURRENT_SYSTEM=$(readlink -f /run/current-system 2>/dev/null || true)\"".to_string(),
        "echo \"PROFILE_SYSTEM=$(readlink -f /nix/var/nix/profiles/system 2>/dev/null || true)\""
            .to_string(),
        "AVAIL=$(df -Pk /boot 2>/dev/null | awk 'NR==2 {print $4}'); \
         if [ -z \"$AVAIL\" ]; then AVAIL=$(df -Pk / 2>/dev/null | awk 'NR==2 {print $4}'); fi; \
         echo \"BOOT_AVAIL_KIB=$AVAIL\""
            .to_string(),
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

/// Parses `build_preflight_cmd` output into `PreflightInfo`.
pub fn parse_preflight_output(stdout: &str) -> PreflightInfo {
    let mut current_system = String::new();
    let mut profile_system = String::new();
    let mut boot_avail_kib = 0u64;

    for line in stdout.lines() {
        if let Some(v) = line.strip_prefix("CURRENT_SYSTEM=") {
            current_system = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("PROFILE_SYSTEM=") {
            profile_system = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("BOOT_AVAIL_KIB=") {
            boot_avail_kib = v.trim().parse().unwrap_or(0);
        }
    }

    let snapshot = parse_systemd_snapshot(stdout);
    let baseline = snapshot_to_baseline(&snapshot);

    PreflightInfo {
        current_system,
        profile_system,
        boot_avail_kib,
        baseline,
    }
}

/// Builds the watchdog shell script executed inside `pluto-watchdog-<tx_id>.service`.
pub fn build_watchdog_script(
    tx_id: &str,
    prev_system: &str,
    confirm_timeout_secs: u64,
    lock_json: &str,
) -> String {
    let armed = format!("/run/pluto-tx-{tx_id}.armed");
    let confirmed = format!("/run/pluto-tx-{tx_id}.confirmed");
    let rolledback = format!("/run/pluto-tx-{tx_id}.rolledback");
    let confirm_lock = format!("/run/pluto-confirm-{tx_id}.lock");
    let activate_unit = format!("pluto-activate-{tx_id}.service");

    format!(
        "export PATH={path}; \
         exec 9>>{lock}; \
         flock -n 9 || exit 42; \
         printf '%s\\n' {lock_json} > {lock}; \
         : > {armed}; \
         sleep {timeout}; \
         exec 8>{confirm_lock}; \
         flock 8; \
         if [ -e {confirmed} ]; then \
           rm -f {lock} {armed} {confirmed} {confirm_lock}; \
           exit 0; \
         fi; \
         : > {rolledback}; \
         systemctl stop {activate_unit} 2>/dev/null || true; \
         {prev}/bin/switch-to-configuration test >/dev/null 2>&1 || true; \
         rm -f {lock} {armed} {confirm_lock}; \
         exit 0",
        path = shell_quote(WATCHDOG_PATH_ENV),
        lock = shell_quote(REMOTE_LOCK_PATH),
        lock_json = shell_quote(lock_json),
        armed = shell_quote(&armed),
        timeout = confirm_timeout_secs.max(5),
        confirm_lock = shell_quote(&confirm_lock),
        confirmed = shell_quote(&confirmed),
        rolledback = shell_quote(&rolledback),
        activate_unit = shell_quote(&activate_unit),
        prev = shell_quote(prev_system),
    )
}

/// Activates `req.new_system` on the target host with locking, magic rollback, and health checks.
pub async fn activate_host(
    ssh: &SshClient,
    req: &ActivateRequest,
    events: &EventSender,
) -> Result<ActivateOutcome, ActivateError> {
    let preflight = run_preflight(ssh, req, events).await?;

    if req.action == ApplyAction::Boot {
        return activate_boot_only(ssh, req, &preflight, events).await;
    }

    if req.no_rollback || !req.rollback_cfg.enable {
        return activate_without_watchdog(ssh, req, &preflight, events).await;
    }

    activate_with_watchdog(ssh, req, &preflight, events).await
}

async fn run_preflight(
    ssh: &SshClient,
    req: &ActivateRequest,
    events: &EventSender,
) -> Result<PreflightInfo, ActivateError> {
    let cmd = build_preflight_cmd(&req.watch_units);
    let out = ssh
        .run(
            &req.target,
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
        return Err(ActivateError::ActivationFailed {
            host: req.host_name.clone(),
            detail: format!("preflight exited with {}: {}", out.exit_code, out.stderr.trim()),
        });
    }

    let mut info = parse_preflight_output(&out.stdout);
    if info.current_system.is_empty() {
        info.current_system = info.profile_system.clone();
    }
    if info.current_system.is_empty() {
        return Err(ActivateError::ActivationFailed {
            host: req.host_name.clone(),
            detail: "could not determine /run/current-system".to_string(),
        });
    }
    if !info.profile_system.is_empty() && info.current_system != info.profile_system {
        events.emit_log(
            &req.host_name,
            LogStream::Stderr,
            format!(
                "warning: /run/current-system ({}) differs from system profile ({})",
                info.current_system, info.profile_system
            ),
        );
    }

    if req.action != ApplyAction::Test && info.boot_avail_kib < MIN_BOOT_FREE_KIB {
        return Err(ActivateError::InsufficientBootSpace {
            host: req.host_name.clone(),
            avail_kib: info.boot_avail_kib,
            required_kib: MIN_BOOT_FREE_KIB,
        });
    }

    Ok(info)
}

async fn activate_boot_only(
    ssh: &SshClient,
    req: &ActivateRequest,
    preflight: &PreflightInfo,
    events: &EventSender,
) -> Result<ActivateOutcome, ActivateError> {
    events.emit(PlutoEvent::HostPhase {
        host: req.host_name.clone(),
        phase: HostPhase::Activating,
        detail: Some("setting boot generation".to_string()),
    });

    let lock_json = serde_json::to_string(&req.lock_info).unwrap_or_else(|_| "{}".to_string());
    let commit_cmd = format!(
        "exec 9>>{lock}; flock -n 9 || exit 42; printf '%s\\n' {lock_json} > {lock}; \
         nix-env -p {prof} --set {new} && {new}/bin/switch-to-configuration boot; \
         rc=$?; rm -f {lock}; exit $rc",
        lock = shell_quote(REMOTE_LOCK_PATH),
        lock_json = shell_quote(&lock_json),
        prof = shell_quote(SYSTEM_PROFILE),
        new = shell_quote(&req.new_system),
    );
    let out = ssh
        .run_privileged(
            &req.target,
            &commit_cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(120)),
                stream_logs: true,
                privileged: true,
            },
        )
        .await?;

    if out.exit_code == 42 {
        return Err(read_lock_held_error(ssh, req, events).await);
    }
    if out.exit_code != 0 {
        return Err(ActivateError::ActivationFailed {
            host: req.host_name.clone(),
            detail: format!("switch-to-configuration boot exited with {}", out.exit_code),
        });
    }

    let reboot_required = check_reboot_required(ssh, &req.target, &req.new_system).await;
    events.emit(PlutoEvent::HostPhase {
        host: req.host_name.clone(),
        phase: HostPhase::Done,
        detail: Some("boot updated".to_string()),
    });
    Ok(ActivateOutcome {
        status: ActivateStatus::Committed,
        previous_system: preflight.current_system.clone(),
        reboot_required,
        detail: None,
    })
}

async fn activate_without_watchdog(
    ssh: &SshClient,
    req: &ActivateRequest,
    preflight: &PreflightInfo,
    events: &EventSender,
) -> Result<ActivateOutcome, ActivateError> {
    let tx_id = sanitize_tx_id(&format!("{}-{}", req.run_id, req.host_name));
    let lock_json = serde_json::to_string(&req.lock_info).unwrap_or_else(|_| "{}".to_string());

    let acquire_cmd = format!(
        "exec 9>>{lock}; flock -n 9 || exit 42; printf '%s\\n' {lock_json} > {lock}",
        lock = shell_quote(REMOTE_LOCK_PATH),
        lock_json = shell_quote(&lock_json),
    );
    let lock_out = ssh
        .run_privileged(
            &req.target,
            &acquire_cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(20)),
                stream_logs: false,
                privileged: true,
            },
        )
        .await?;
    if lock_out.exit_code == 42 {
        return Err(read_lock_held_error(ssh, req, events).await);
    }

    let res = run_no_rollback_body(ssh, req, preflight, &tx_id, events).await;
    let _ = ssh
        .run_privileged(
            &req.target,
            &format!("rm -f {}", shell_quote(REMOTE_LOCK_PATH)),
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(15)),
                stream_logs: false,
                privileged: true,
            },
        )
        .await;
    res
}

async fn run_no_rollback_body(
    ssh: &SshClient,
    req: &ActivateRequest,
    preflight: &PreflightInfo,
    tx_id: &str,
    events: &EventSender,
) -> Result<ActivateOutcome, ActivateError> {
    events.emit(PlutoEvent::HostPhase {
        host: req.host_name.clone(),
        phase: HostPhase::Activating,
        detail: Some("activating without watchdog".to_string()),
    });

    run_managed_activation(ssh, req, tx_id, 180, req.action).await?;

    if req.action == ApplyAction::Switch {
        let set_cmd = format!(
            "nix-env -p {} --set {}",
            shell_quote(SYSTEM_PROFILE),
            shell_quote(&req.new_system)
        );
        let out = ssh
            .run_privileged(
                &req.target,
                &set_cmd,
                SshExecOpts {
                    mode: SshMode::Multiplexed,
                    timeout: Some(Duration::from_secs(60)),
                    stream_logs: true,
                    privileged: true,
                },
            )
            .await?;
        if out.exit_code != 0 {
            return Err(ActivateError::ActivationFailed {
                host: req.host_name.clone(),
                detail: format!("nix-env --set exited with {}", out.exit_code),
            });
        }
    }

    if let Err(reason) = verify_post_activation(ssh, req, &preflight.baseline, events).await {
        return Err(ActivateError::ActivationFailed {
            host: req.host_name.clone(),
            detail: reason,
        });
    }

    let reboot_required = check_reboot_required(ssh, &req.target, &req.new_system).await;
    events.emit(PlutoEvent::HostPhase {
        host: req.host_name.clone(),
        phase: HostPhase::Done,
        detail: None,
    });
    Ok(ActivateOutcome {
        status: ActivateStatus::Committed,
        previous_system: preflight.current_system.clone(),
        reboot_required,
        detail: None,
    })
}

async fn activate_with_watchdog(
    ssh: &SshClient,
    req: &ActivateRequest,
    preflight: &PreflightInfo,
    events: &EventSender,
) -> Result<ActivateOutcome, ActivateError> {
    let tx_id = sanitize_tx_id(&format!("{}-{}", req.run_id, req.host_name));
    events.emit(PlutoEvent::HostPhase {
        host: req.host_name.clone(),
        phase: HostPhase::Activating,
        detail: Some("arming rollback watchdog".to_string()),
    });
    arm_watchdog_and_lock(ssh, req, &preflight.current_system, &tx_id, events).await?;

    events.emit(PlutoEvent::HostPhase {
        host: req.host_name.clone(),
        phase: HostPhase::Activating,
        detail: Some("switching configuration".to_string()),
    });

    let act_timeout = compute_activate_timeout(req.rollback_cfg.confirm_timeout_secs);
    if let Err(err) = run_managed_activation(ssh, req, &tx_id, act_timeout, ApplyAction::Test).await {
        return handle_failure_and_rollback(ssh, req, preflight, &tx_id, err.to_string(), events).await;
    }

    if let Err(reason) = verify_post_activation(ssh, req, &preflight.baseline, events).await {
        return handle_failure_and_rollback(ssh, req, preflight, &tx_id, reason, events).await;
    }

    events.emit(PlutoEvent::HostPhase {
        host: req.host_name.clone(),
        phase: HostPhase::Finalizing,
        detail: Some("committing boot generation".to_string()),
    });

    commit_activation(ssh, req, preflight, &tx_id, events).await
}

async fn arm_watchdog_and_lock(
    ssh: &SshClient,
    req: &ActivateRequest,
    prev_system: &str,
    tx_id: &str,
    events: &EventSender,
) -> Result<(), ActivateError> {
    let lock_json = serde_json::to_string(&req.lock_info).unwrap_or_else(|_| "{}".to_string());
    let script = build_watchdog_script(
        tx_id,
        prev_system,
        req.rollback_cfg.confirm_timeout_secs,
        &lock_json,
    );
    let unit = format!("pluto-watchdog-{tx_id}");
    let armed = format!("/run/pluto-tx-{tx_id}.armed");
    let rolledback = format!("/run/pluto-tx-{tx_id}.rolledback");

    let start_cmd = format!(
        "rm -f {armed} {rolledback}; \
         systemctl reset-failed {unit}.service 2>/dev/null || true; \
         systemd-run --unit={unit} --service-type=exec /bin/sh -c {script}",
        armed = shell_quote(&armed),
        rolledback = shell_quote(&rolledback),
        unit = shell_quote(&unit),
        script = shell_quote(&script),
    );

    let out = ssh
        .run_privileged(
            &req.target,
            &start_cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(20)),
                stream_logs: false,
                privileged: true,
            },
        )
        .await?;

    if out.exit_code != 0 {
        return Err(ActivateError::WatchdogArmFailed {
            host: req.host_name.clone(),
            detail: format!("systemd-run exited with {}: {}", out.exit_code, out.stderr.trim()),
        });
    }

    let poll_cmd = format!(
        "if [ -e {armed} ]; then echo 'ARMED'; \
         else \
           state=$(systemctl show -p ActiveState --value {unit}.service 2>/dev/null || echo unknown); \
           status=$(systemctl show -p ExecMainStatus --value {unit}.service 2>/dev/null || echo 1); \
           echo \"STATE=$state:$status\"; \
         fi",
        armed = shell_quote(&armed),
        unit = shell_quote(&unit),
    );

    for _ in 0..25 {
        let poll = ssh
            .run_privileged(
                &req.target,
                &poll_cmd,
                SshExecOpts {
                    mode: SshMode::Multiplexed,
                    timeout: Some(Duration::from_secs(10)),
                    stream_logs: false,
                    privileged: true,
                },
            )
            .await?;

        let trimmed = poll.stdout.trim();
        if trimmed == "ARMED" {
            return Ok(());
        }
        if let Some(rest) = trimmed.strip_prefix("STATE=")
            && let Some((state, status)) = rest.split_once(':')
            && matches!(state, "failed" | "inactive")
        {
            let _ = ssh
                .run_privileged(
                    &req.target,
                    &format!("systemctl reset-failed {}.service 2>/dev/null || true", shell_quote(&unit)),
                    SshExecOpts {
                        mode: SshMode::Multiplexed,
                        timeout: Some(Duration::from_secs(10)),
                        stream_logs: false,
                        privileged: true,
                    },
                )
                .await;
            if status == "42" {
                return Err(read_lock_held_error(ssh, req, events).await);
            }
            return Err(ActivateError::WatchdogArmFailed {
                host: req.host_name.clone(),
                detail: format!("watchdog exited early ({state}, status {status})"),
            });
        }
        sleep(Duration::from_millis(200)).await;
    }

    Err(ActivateError::WatchdogArmFailed {
        host: req.host_name.clone(),
        detail: "timed out waiting for watchdog arm marker".to_string(),
    })
}

async fn read_lock_held_error(
    ssh: &SshClient,
    req: &ActivateRequest,
    events: &EventSender,
) -> ActivateError {
    let out = ssh
        .run(
            &req.target,
            &format!("cat {} 2>/dev/null || true", shell_quote(REMOTE_LOCK_PATH)),
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(10)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await;

    let holder = match out {
        Ok(o) => match serde_json::from_str::<LockInfo>(o.stdout.trim()) {
            Ok(info) => {
                events.emit(PlutoEvent::HostLocked {
                    host: req.host_name.clone(),
                    holder: info.clone(),
                });
                format!("{} ({})", info.engineer, info.run_id)
            }
            Err(_) if !o.stdout.trim().is_empty() => o.stdout.trim().to_string(),
            Err(_) => "another deployment".to_string(),
        },
        Err(_) => "another deployment".to_string(),
    };

    events.emit(PlutoEvent::HostPhase {
        host: req.host_name.clone(),
        phase: HostPhase::Failed,
        detail: Some(format!("locked by {holder}")),
    });

    ActivateError::LockHeld {
        host: req.host_name.clone(),
        holder,
    }
}

async fn run_managed_activation(
    ssh: &SshClient,
    req: &ActivateRequest,
    tx_id: &str,
    timeout_secs: u64,
    action: ApplyAction,
) -> Result<(), ActivateError> {
    let unit = format!("pluto-activate-{tx_id}");
    let verb = match action {
        ApplyAction::Switch => "switch",
        ApplyAction::Test => "test",
        ApplyAction::Boot => "boot",
    };

    let cmd = format!(
        "systemctl reset-failed {unit}.service 2>/dev/null || true; \
         systemd-run --wait --pipe --unit={unit} \
         --setenv=PATH={path} \
         --property=TimeoutStartSec={timeout_secs} \
         {new}/bin/switch-to-configuration {verb}",
        unit = shell_quote(&unit),
        path = shell_quote(WATCHDOG_PATH_ENV),
        new = shell_quote(&req.new_system),
    );

    let out = ssh
        .run_privileged(
            &req.target,
            &cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(timeout_secs + 15)),
                stream_logs: true,
                privileged: true,
            },
        )
        .await?;

    if out.exit_code != 0 {
        let msg = if out.stderr.trim().is_empty() {
            format!("switch-to-configuration {verb} exited with {}", out.exit_code)
        } else {
            out.stderr.trim().to_string()
        };
        return Err(ActivateError::ActivationFailed {
            host: req.host_name.clone(),
            detail: msg,
        });
    }

    Ok(())
}

async fn verify_post_activation(
    ssh: &SshClient,
    req: &ActivateRequest,
    baseline: &SystemdBaseline,
    events: &EventSender,
) -> Result<(), String> {
    events.emit(PlutoEvent::HostPhase {
        host: req.host_name.clone(),
        phase: HostPhase::Checking,
        detail: Some("verifying fresh ssh".to_string()),
    });
    let started = Instant::now();
    let fresh_res = ssh
        .run(
            &req.target,
            "true",
            SshExecOpts {
                mode: SshMode::Fresh,
                timeout: Some(Duration::from_secs(15)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await;

    let (fresh_ok, fresh_msg) = match fresh_res {
        Ok(out) if out.exit_code == 0 => (true, "fresh SSH login succeeded".to_string()),
        Ok(out) => (
            false,
            format!("fresh SSH exited with {}: {}", out.exit_code, out.stderr.trim()),
        ),
        Err(err) => (false, format!("fresh SSH failed: {err}")),
    };

    events.emit(PlutoEvent::HostCheckResult {
        host: req.host_name.clone(),
        name: "fresh-ssh".to_string(),
        passed: fresh_ok,
        elapsed_ms: started.elapsed().as_millis() as u64,
        message: fresh_msg.clone(),
    });
    if !fresh_ok {
        return Err(fresh_msg);
    }

    if req.rollback_cfg.soak_secs > 0 {
        events.emit(PlutoEvent::HostPhase {
            host: req.host_name.clone(),
            phase: HostPhase::Soaking,
            detail: Some(format!("{}s", req.rollback_cfg.soak_secs)),
        });
        sleep(Duration::from_secs(req.rollback_cfg.soak_secs)).await;
    }

    events.emit(PlutoEvent::HostPhase {
        host: req.host_name.clone(),
        phase: HostPhase::Checking,
        detail: Some("checking systemd units".to_string()),
    });

    let sys_outcomes =
        verify_systemd_post_soak(ssh, &req.target, baseline, &req.watch_units, events)
            .await
            .map_err(|e| format!("systemd check failed: {e}"))?;
    if let Some(failed) = first_failed_check(&sys_outcomes) {
        return Err(failed);
    }

    if !req.checks.is_empty() {
        events.emit(PlutoEvent::HostPhase {
            host: req.host_name.clone(),
            phase: HostPhase::Checking,
            detail: Some("running health checks".to_string()),
        });
        let custom_outcomes = run_custom_checks(ssh, &req.target, &req.checks, events).await;
        if let Some(failed) = first_failed_check(&custom_outcomes) {
            return Err(failed);
        }
    }

    Ok(())
}

fn first_failed_check(outcomes: &[CheckOutcome]) -> Option<String> {
    outcomes
        .iter()
        .find(|o| !o.passed)
        .map(|o| format!("check '{}' failed: {}", o.name, o.message))
}

async fn commit_activation(
    ssh: &SshClient,
    req: &ActivateRequest,
    preflight: &PreflightInfo,
    tx_id: &str,
    events: &EventSender,
) -> Result<ActivateOutcome, ActivateError> {
    let confirmed = format!("/run/pluto-tx-{tx_id}.confirmed");
    let rolledback = format!("/run/pluto-tx-{tx_id}.rolledback");
    let armed = format!("/run/pluto-tx-{tx_id}.armed");
    let confirm_lock = format!("/run/pluto-confirm-{tx_id}.lock");
    let watchdog_unit = format!("pluto-watchdog-{tx_id}.service");

    let boot_part = if req.action == ApplyAction::Switch {
        format!(
            "nix-env -p {prof} --set {new} && {new}/bin/switch-to-configuration boot",
            prof = shell_quote(SYSTEM_PROFILE),
            new = shell_quote(&req.new_system),
        )
    } else {
        "true".to_string()
    };

    let commit_cmd = format!(
        "exec 8>{confirm_lock}; flock 8; \
         if [ -e {rolledback} ]; then \
           rm -f {rolledback}; \
           echo 'ALREADY_ROLLED_BACK'; \
           exit 0; \
         fi; \
         : > {confirmed}; \
         {boot_part}; \
         rc=$?; \
         systemctl stop {watchdog} 2>/dev/null || true; \
         rm -f {lock} {armed} {confirmed} {confirm_lock} /tmp/pluto-gcroot-*; \
         exit $rc",
        confirm_lock = shell_quote(&confirm_lock),
        rolledback = shell_quote(&rolledback),
        confirmed = shell_quote(&confirmed),
        boot_part = boot_part,
        watchdog = shell_quote(&watchdog_unit),
        lock = shell_quote(REMOTE_LOCK_PATH),
        armed = shell_quote(&armed),
    );

    let out = ssh
        .run_privileged(
            &req.target,
            &commit_cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(120)),
                stream_logs: true,
                privileged: true,
            },
        )
        .await?;

    if out.stdout.trim() == "ALREADY_ROLLED_BACK" {
        events.emit(PlutoEvent::HostPhase {
            host: req.host_name.clone(),
            phase: HostPhase::RolledBack,
            detail: Some("watchdog rolled back before commit".to_string()),
        });
        return Ok(ActivateOutcome {
            status: ActivateStatus::RolledBack,
            previous_system: preflight.current_system.clone(),
            reboot_required: false,
            detail: Some("watchdog rolled back before commit".to_string()),
        });
    }

    if out.exit_code != 0 {
        return handle_failure_and_rollback(
            ssh,
            req,
            preflight,
            tx_id,
            format!("commit exited with {}", out.exit_code),
            events,
        )
        .await;
    }

    let reboot_required = check_reboot_required(ssh, &req.target, &req.new_system).await;
    events.emit(PlutoEvent::HostPhase {
        host: req.host_name.clone(),
        phase: HostPhase::Done,
        detail: if reboot_required {
            Some("reboot required".to_string())
        } else {
            None
        },
    });
    Ok(ActivateOutcome {
        status: ActivateStatus::Committed,
        previous_system: preflight.current_system.clone(),
        reboot_required,
        detail: None,
    })
}

async fn handle_failure_and_rollback(
    ssh: &SshClient,
    req: &ActivateRequest,
    preflight: &PreflightInfo,
    tx_id: &str,
    reason: String,
    events: &EventSender,
) -> Result<ActivateOutcome, ActivateError> {
    events.emit_log(&req.host_name, LogStream::Stderr, format!("rolling back: {reason}"));

    let rolledback = format!("/run/pluto-tx-{tx_id}.rolledback");
    let armed = format!("/run/pluto-tx-{tx_id}.armed");
    let confirm_lock = format!("/run/pluto-confirm-{tx_id}.lock");
    let activate_unit = format!("pluto-activate-{tx_id}.service");
    let watchdog_unit = format!("pluto-watchdog-{tx_id}.service");

    let rollback_cmd = format!(
        "export PATH={path}; \
         exec 8>{confirm_lock}; flock 8; \
         if [ -e {rolledback} ]; then \
           rm -f {rolledback} {armed} {confirm_lock} {lock} /tmp/pluto-gcroot-*; \
           echo 'DONE'; \
           exit 0; \
         fi; \
         : > {rolledback}; \
         systemctl stop {activate_unit} 2>/dev/null || true; \
         {prev}/bin/switch-to-configuration test; \
         rc=$?; \
         systemctl stop {watchdog_unit} 2>/dev/null || true; \
         rm -f {lock} {armed} {rolledback} {confirm_lock} /tmp/pluto-gcroot-*; \
         exit $rc",
        path = shell_quote(WATCHDOG_PATH_ENV),
        confirm_lock = shell_quote(&confirm_lock),
        rolledback = shell_quote(&rolledback),
        armed = shell_quote(&armed),
        lock = shell_quote(REMOTE_LOCK_PATH),
        activate_unit = shell_quote(&activate_unit),
        prev = shell_quote(&preflight.current_system),
        watchdog_unit = shell_quote(&watchdog_unit),
    );

    let rb_res = ssh
        .run_privileged(
            &req.target,
            &rollback_cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(30)),
                stream_logs: true,
                privileged: true,
            },
        )
        .await;

    let recovered = match rb_res {
        Ok(out) if out.exit_code == 0 => verify_recovered_fresh_ssh(ssh, &req.target, &preflight.current_system).await,
        _ => wait_for_watchdog_recovery(ssh, req, &preflight.current_system, &rolledback).await,
    };

    if recovered {
        events.emit(PlutoEvent::HostPhase {
            host: req.host_name.clone(),
            phase: HostPhase::RolledBack,
            detail: Some(reason.clone()),
        });
        Ok(ActivateOutcome {
            status: ActivateStatus::RolledBack,
            previous_system: preflight.current_system.clone(),
            reboot_required: false,
            detail: Some(reason),
        })
    } else {
        let detail = format!("{reason}; host did not recover to {}", preflight.current_system);
        events.emit(PlutoEvent::HostPhase {
            host: req.host_name.clone(),
            phase: HostPhase::Failed,
            detail: Some(detail.clone()),
        });
        Err(ActivateError::RollbackFailed {
            host: req.host_name.clone(),
            detail,
        })
    }
}

async fn verify_recovered_fresh_ssh(
    ssh: &SshClient,
    target: &SshTarget,
    expected_system: &str,
) -> bool {
    let check_cmd = format!(
        "[ \"$(readlink -f /run/current-system 2>/dev/null)\" = {} ]",
        shell_quote(expected_system)
    );
    matches!(
        ssh.run(
            target,
            &check_cmd,
            SshExecOpts {
                mode: SshMode::Fresh,
                timeout: Some(Duration::from_secs(15)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await,
        Ok(out) if out.exit_code == 0
    )
}

async fn wait_for_watchdog_recovery(
    ssh: &SshClient,
    req: &ActivateRequest,
    expected_system: &str,
    rolledback_marker: &str,
) -> bool {
    let wait_budget = Duration::from_secs(req.rollback_cfg.confirm_timeout_secs + 25);
    let deadline = Instant::now() + wait_budget;

    while Instant::now() < deadline {
        if verify_recovered_fresh_ssh(ssh, &req.target, expected_system).await {
            let _ = ssh
                .run_privileged(
                    &req.target,
                    &format!("rm -f {}", shell_quote(rolledback_marker)),
                    SshExecOpts {
                        mode: SshMode::Fresh,
                        timeout: Some(Duration::from_secs(10)),
                        stream_logs: false,
                        privileged: true,
                    },
                )
                .await;
            return true;
        }
        sleep(Duration::from_secs(2)).await;
    }

    false
}

/// Checks whether kernel, initrd, modules, or kernel params differ from `/run/booted-system`.
pub async fn check_reboot_required(ssh: &SshClient, target: &SshTarget, new_system: &str) -> bool {
    let cmd = format!(
        "if [ ! -d /run/booted-system ]; then exit 1; fi; \
         [ \"$(readlink -f /run/booted-system/kernel)\" != \"$(readlink -f {new}/kernel)\" ] || \
         [ \"$(readlink -f /run/booted-system/initrd)\" != \"$(readlink -f {new}/initrd)\" ] || \
         [ \"$(readlink -f /run/booted-system/kernel-modules)\" != \"$(readlink -f {new}/kernel-modules)\" ] || \
         [ \"$(cat /run/booted-system/kernel-params 2>/dev/null)\" != \"$(cat {new}/kernel-params 2>/dev/null)\" ]",
        new = shell_quote(new_system),
    );
    matches!(
        ssh.run(
            target,
            &cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(10)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await,
        Ok(out) if out.exit_code == 0
    )
}

/// Captures a baseline when a caller needs `SystemdBaseline` outside `activate_host`.
pub async fn probe_baseline(
    ssh: &SshClient,
    target: &SshTarget,
    watch_units: &[String],
) -> Result<SystemdBaseline, ActivateError> {
    Ok(capture_systemd_baseline(ssh, target, watch_units).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_transaction_ids_and_computes_timeouts() {
        assert_eq!(sanitize_tx_id("20261201T19Z/nuc_01"), "20261201T19Z-nuc-01");
        assert_eq!(sanitize_tx_id(""), "tx");
        assert_eq!(compute_activate_timeout(60), 55);
        assert_eq!(compute_activate_timeout(10), 15);
    }

    #[test]
    fn parses_preflight_output_and_baseline() {
        let stdout = concat!(
            "CURRENT_SYSTEM=/nix/store/curr-sys\n",
            "PROFILE_SYSTEM=/nix/store/prof-sys\n",
            "BOOT_AVAIL_KIB=524288\n",
            "FAILED_BEGIN\n",
            "old.service loaded failed failed Old\n",
            "FAILED_END\n",
            "WATCH_BEGIN\n",
            "api.service\tactive\t1\n",
            "WATCH_END\n",
        );

        let info = parse_preflight_output(stdout);
        assert_eq!(info.current_system, "/nix/store/curr-sys");
        assert_eq!(info.profile_system, "/nix/store/prof-sys");
        assert_eq!(info.boot_avail_kib, 524_288);
        assert!(info.baseline.failed_units.contains("old.service"));
        assert_eq!(info.baseline.watch_restarts.get("api.service"), Some(&1));
    }

    #[test]
    fn watchdog_script_uses_append_before_flock_and_confirm_lock() {
        let script = build_watchdog_script(
            "run-1-vm-01",
            "/nix/store/prev-sys",
            45,
            r#"{"engineer":"alice"}"#,
        );
        assert!(script.contains("exec 9>>'/run/pluto.lock'; flock -n 9 || exit 42;"));
        assert!(script.contains("sleep 45;"));
        assert!(script.contains("flock 8;"));
        assert!(script.contains("'/nix/store/prev-sys'/bin/switch-to-configuration test"));
    }
}
