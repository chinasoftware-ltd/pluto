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
const CURRENT_SYSTEM_LINK: &str = "/run/current-system";
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
const WATCHDOG_PATH_ENV: &str =
    "/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/run/wrappers/bin:/sbin:/bin:/usr/sbin:/usr/bin";
const ACTIVATION_STOP_TIMEOUT_SECS: u64 = 3;
const MIN_ACTIVATION_BUDGET_SECS: u64 = 5;
const CHECK_AND_COMMIT_BUDGET_SECS: u64 = 7;
const MIN_CHECK_BUDGET_SECS: u64 = 5;
const PROFILE_SET_TIMEOUT_SECS: u64 = 60;
const BOOT_INSTALL_TIMEOUT_SECS: u64 = 300;
const DRY_ACTIVATE_TIMEOUT_SECS: u64 = 120;
const BOOT_STEP_WORST_SECS: u64 = PROFILE_SET_TIMEOUT_SECS + BOOT_INSTALL_TIMEOUT_SECS + 15;
const NO_ROLLBACK_SSH_TIMEOUT_SECS: u64 = 1_800;
const RECOVERY_POLL_SECS: u64 = if cfg!(test) { 1 } else { 30 };
const COMMIT_RECOVERY_POLL_SECS: u64 = if cfg!(test) { 1 } else { BOOT_STEP_WORST_SECS };
const COMMIT_RECOVERY_MAX_SECS: u64 = if cfg!(test) { 3 } else { BOOT_STEP_WORST_SECS * 2 + 30 };
const RECOVERY_POLL_INTERVAL: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(2)
};
const WATCHDOG_POLL_INTERVAL: Duration = if cfg!(test) {
    Duration::from_millis(10)
} else {
    Duration::from_millis(200)
};
const WATCHDOG_WAIT_SLACK_SECS: u64 = if cfg!(test) { 2 } else { 25 };

const WATCHDOG_INTERRUPTED_MARKER: &str = "PLUTO_WATCHDOG_INTERRUPTED";
const WATCHDOG_ROLLBACK_OK_MARKER: &str = "PLUTO_WATCHDOG_ROLLBACK_OK";
const WATCHDOG_ROLLBACK_FAILED_PREFIX: &str = "PLUTO_WATCHDOG_ROLLBACK_FAILED:";
const WATCHDOG_ROLLBACK_INCOMPLETE_MARKER: &str = "PLUTO_WATCHDOG_ROLLBACK_INCOMPLETE";
const WATCHDOG_ROLLBACK_LOG_END_MARKER: &str = "PLUTO_WATCHDOG_ROLLBACK_LOG_END";
const CONTROLLER_ROLLBACK_DONE_PREFIX: &str = "PLUTO_CONTROLLER_ROLLBACK_DONE:";
const ALREADY_COMMITTED_MARKER: &str = "PLUTO_ALREADY_COMMITTED";
const ALREADY_ROLLED_BACK_OK_MARKER: &str = "PLUTO_ALREADY_ROLLED_BACK_OK";
const ALREADY_ROLLED_BACK_FAILED_MARKER: &str = "PLUTO_ALREADY_ROLLED_BACK_FAILED";
const COMMIT_FAILED_PREFIX: &str = "PLUTO_COMMIT_FAILED:";
const LOCK_TAKEN_MARKER: &str = "PLUTO_LOCK_TAKEN";
const PROBE_PREFIX: &str = "PLUTO_PROBE=";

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
    pub boot_id: String,
    pub boot_avail_kib: u64,
    pub baseline: SystemdBaseline,
}

impl PreflightInfo {
    fn restore_profile(&self) -> &str {
        if !self.profile_system.is_empty() {
            &self.profile_system
        } else {
            &self.current_system
        }
    }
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

/// Host-side runtime paths and systemd unit names for one activation transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxPaths {
    pub lock_path: String,
    pub confirm_lock: String,
    pub armed: String,
    pub confirmed: String,
    pub boot_dirty: String,
    pub rollback_started: String,
    pub rolledback_ok: String,
    pub rolledback_failed: String,
    pub rollback_log: String,
    pub activate_unit: String,
    pub watchdog_unit: String,
    pub system_profile: String,
    pub current_system_link: String,
    pub boot_id_path: String,
    gcroot_glob: Option<&'static str>,
}

impl TxPaths {
    /// Builds production `/run` paths and transient systemd unit names for `tx_id`.
    pub fn new(tx_id: &str) -> Self {
        let mut paths = Self::in_dir("/run", tx_id);
        paths.lock_path = REMOTE_LOCK_PATH.to_string();
        paths.system_profile = SYSTEM_PROFILE.to_string();
        paths.current_system_link = CURRENT_SYSTEM_LINK.to_string();
        paths.boot_id_path = BOOT_ID_PATH.to_string();
        paths.gcroot_glob = Some("/tmp/pluto-gcroot-*");
        paths
    }

    /// Builds isolated transaction paths rooted under `run_dir` for testing.
    pub fn in_dir(run_dir: &str, tx_id: &str) -> Self {
        let dir = run_dir.trim_end_matches('/');
        Self {
            lock_path: format!("{dir}/pluto.lock"),
            confirm_lock: format!("{dir}/pluto-confirm-{tx_id}.lock"),
            armed: format!("{dir}/pluto-tx-{tx_id}.armed"),
            confirmed: format!("{dir}/pluto-tx-{tx_id}.confirmed"),
            boot_dirty: format!("{dir}/pluto-tx-{tx_id}.boot.dirty"),
            rollback_started: format!("{dir}/pluto-tx-{tx_id}.rollback.started"),
            rolledback_ok: format!("{dir}/pluto-tx-{tx_id}.rolledback.ok"),
            rolledback_failed: format!("{dir}/pluto-tx-{tx_id}.rolledback.failed"),
            rollback_log: format!("{dir}/pluto-tx-{tx_id}.rollback.log"),
            activate_unit: format!("pluto-activate-{tx_id}.service"),
            watchdog_unit: format!("pluto-watchdog-{tx_id}.service"),
            system_profile: format!("{dir}/system-profile"),
            current_system_link: format!("{dir}/current-system"),
            boot_id_path: format!("{dir}/boot-id"),
            gcroot_glob: None,
        }
    }

    fn activate_unit_base(&self) -> &str {
        self.activate_unit
            .strip_suffix(".service")
            .unwrap_or(&self.activate_unit)
    }

    fn watchdog_unit_base(&self) -> &str {
        self.watchdog_unit
            .strip_suffix(".service")
            .unwrap_or(&self.watchdog_unit)
    }

    fn marker_paths(&self) -> [&str; 7] {
        [
            &self.armed,
            &self.confirmed,
            &self.boot_dirty,
            &self.rollback_started,
            &self.rolledback_ok,
            &self.rolledback_failed,
            &self.rollback_log,
        ]
    }

    fn tx_markers_quoted(&self) -> String {
        self.marker_paths()
            .into_iter()
            .map(shell_quote)
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn cleanup_without_lock_quoted(&self) -> String {
        let mut parts: Vec<String> = self
            .marker_paths()
            .into_iter()
            .chain(std::iter::once(self.confirm_lock.as_str()))
            .map(shell_quote)
            .collect();
        if let Some(glob) = self.gcroot_glob {
            parts.push(glob.to_string());
        }
        parts.join(" ")
    }

    fn cleanup_keeping_confirmed_quoted(&self) -> String {
        let mut parts: Vec<String> = self
            .marker_paths()
            .into_iter()
            .filter(|p| *p != self.confirmed.as_str())
            .map(shell_quote)
            .collect();
        if let Some(glob) = self.gcroot_glob {
            parts.push(glob.to_string());
        }
        parts.join(" ")
    }
}

/// Parameters for rendering the host-local watchdog shell script.
pub struct WatchdogScriptOpts<'a> {
    pub paths: &'a TxPaths,
    pub prev_system: &'a str,
    pub restore_profile: &'a str,
    pub timeout_secs: u64,
    pub rollback_timeout_secs: u64,
    pub lock_json: &'a str,
    pub run_id: &'a str,
    pub path_env: &'a str,
}

/// Parameters for rendering the privileged controller rollback script.
pub struct ControllerRollbackOpts<'a> {
    pub paths: &'a TxPaths,
    pub prev_system: &'a str,
    pub restore_profile: &'a str,
    pub rollback_timeout_secs: u64,
    pub lock_wait_secs: u64,
    pub lock_json: &'a str,
    pub run_id: &'a str,
    pub path_env: &'a str,
}

/// Parameters for rendering the privileged commit script.
pub struct CommitScriptOpts<'a> {
    pub paths: &'a TxPaths,
    pub new_system: &'a str,
    pub restore_profile: Option<&'a str>,
    pub is_switch: bool,
    pub lock_wait_secs: u64,
    pub run_id: &'a str,
    pub path_env: &'a str,
}

/// Parsed outcome of running the privileged controller rollback script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerRollbackReport {
    pub script_reached: bool,
    pub already_committed: bool,
    pub watchdog_succeeded: bool,
    pub watchdog_failed_code: Option<String>,
    pub watchdog_incomplete: bool,
    pub lock_taken: bool,
    pub watchdog_log: String,
    pub retry_log: String,
    pub exit_code: i32,
}

/// Computes the activation timeout leaving budget for stop, soak, checks, and commit.
pub fn compute_activate_timeout(confirm_timeout_secs: u64, soak_secs: u64) -> Option<u64> {
    let min_reserved = soak_secs
        .saturating_add(ACTIVATION_STOP_TIMEOUT_SECS)
        .saturating_add(MIN_CHECK_BUDGET_SECS);
    if confirm_timeout_secs < min_reserved.saturating_add(MIN_ACTIVATION_BUDGET_SECS) {
        return None;
    }
    let preferred_reserved = soak_secs
        .saturating_add(ACTIVATION_STOP_TIMEOUT_SECS)
        .saturating_add(CHECK_AND_COMMIT_BUDGET_SECS);
    if confirm_timeout_secs >= preferred_reserved.saturating_add(MIN_ACTIVATION_BUDGET_SECS) {
        Some(confirm_timeout_secs - preferred_reserved)
    } else {
        Some(confirm_timeout_secs - min_reserved)
    }
}

/// Validates that `cfg` leaves enough time for activation after soak and checks.
pub fn validate_rollback_window(
    host: &str,
    cfg: &MagicRollbackConfig,
) -> Result<u64, ActivateError> {
    compute_activate_timeout(cfg.confirm_timeout_secs, cfg.soak_secs).ok_or_else(|| {
        ActivateError::WatchdogArmFailed {
            host: host.to_string(),
            detail: format!(
                "magicRollback.confirmTimeoutSecs ({}s) leaves no time for activation after soak ({}s) and checks",
                cfg.confirm_timeout_secs, cfg.soak_secs
            ),
        }
    })
}

/// Builds the remote `systemd-run` activation command for `verb`.
pub fn build_managed_activation_cmd(
    paths: &TxPaths,
    new_system: &str,
    timeout_secs: Option<u64>,
    verb: &str,
) -> String {
    build_managed_activation_cmd_with_path(paths, new_system, timeout_secs, verb, WATCHDOG_PATH_ENV)
}

fn build_managed_activation_cmd_with_path(
    paths: &TxPaths,
    new_system: &str,
    timeout_secs: Option<u64>,
    verb: &str,
    path_env: &str,
) -> String {
    let timeout_props = match timeout_secs {
        Some(secs) => format!(
            "--property=TimeoutStartSec={secs} --property=TimeoutStopSec={ACTIVATION_STOP_TIMEOUT_SECS}"
        ),
        None => "--property=TimeoutStartSec=infinity".to_string(),
    };
    format!(
        "export PATH={path}; \
         systemctl reset-failed {unit_svc} 2>/dev/null || true; \
         LC_ALL=C systemd-run --wait --pipe --unit={unit} \
         --service-type=oneshot \
         --setenv=PATH={path} \
         {timeout_props} \
         {new}/bin/switch-to-configuration {verb}; \
         rc=$?; \
         if [ -e {started} ] || [ -e {ok} ] || [ -e {failed} ]; then \
           echo {interrupted} >&2; \
           if [ \"$rc\" -eq 0 ]; then rc=124; fi; \
         fi; \
         exit \"$rc\"",
        unit_svc = shell_quote(&paths.activate_unit),
        unit = shell_quote(paths.activate_unit_base()),
        path = shell_quote(path_env),
        new = shell_quote(new_system),
        started = shell_quote(&paths.rollback_started),
        ok = shell_quote(&paths.rolledback_ok),
        failed = shell_quote(&paths.rolledback_failed),
        interrupted = shell_quote(WATCHDOG_INTERRUPTED_MARKER),
    )
}

/// Validates `systemd-run --wait` exit code and stderr metadata for an activation run.
pub fn check_activation_output(
    host: &str,
    verb: &str,
    exit_code: i32,
    stderr: &str,
) -> Result<(), ActivateError> {
    if let Some(detail) = activation_failure_detail(verb, exit_code, stderr) {
        return Err(ActivateError::ActivationFailed {
            host: host.to_string(),
            detail,
        });
    }
    Ok(())
}

fn activation_failure_detail(verb: &str, exit_code: i32, stderr: &str) -> Option<String> {
    let footer = parse_systemd_run_footer(stderr);
    if footer.unit_result.as_deref() == Some("timeout") {
        return Some(match footer.termination {
            Some(term) => format!("switch-to-configuration {verb} timed out ({term})"),
            None => format!("switch-to-configuration {verb} timed out"),
        });
    }
    if footer.watchdog_interrupted {
        return Some(match footer.termination {
            Some(term) => {
                format!("switch-to-configuration {verb} interrupted by rollback watchdog ({term})")
            }
            None => format!("switch-to-configuration {verb} interrupted by rollback watchdog"),
        });
    }
    if let Some(detail) = termination_failure_detail(verb, exit_code, stderr, &footer) {
        return Some(detail);
    }
    if let Some(res) = footer.unit_result.as_deref()
        && res != "success"
    {
        return Some(format!("switch-to-configuration {verb} failed (result: {res})"));
    }
    if exit_code == 255 && footer.unit_result.is_none() && footer.termination.is_none() {
        return Some(match extract_meaningful_failure_line(stderr) {
            Some(line) => {
                format!("SSH connection lost during switch-to-configuration {verb}: {line}")
            }
            None => format!("SSH connection lost during switch-to-configuration {verb}"),
        });
    }
    if exit_code != 0 {
        return Some(match extract_meaningful_failure_line(stderr) {
            Some(line) => format!("switch-to-configuration {verb} exited with {exit_code}: {line}"),
            None => format!("switch-to-configuration {verb} exited with {exit_code}"),
        });
    }
    None
}

fn termination_failure_detail(
    verb: &str,
    exit_code: i32,
    stderr: &str,
    footer: &SystemdRunFooter,
) -> Option<String> {
    let term = footer.termination.as_deref()?;
    match classify_termination(term) {
        Some(AbnormalTermination::Signal) => {
            Some(format!("switch-to-configuration {verb} interrupted ({term})"))
        }
        Some(AbnormalTermination::NonZeroExit) => Some(match extract_meaningful_failure_line(stderr)
        {
            Some(line) => format!("switch-to-configuration {verb} exited with {exit_code}: {line}"),
            None => format!("switch-to-configuration {verb} failed ({term})"),
        }),
        None if footer.unit_result.as_deref() == Some("signal") => {
            Some(format!("switch-to-configuration {verb} interrupted ({term})"))
        }
        None => None,
    }
}

struct SystemdRunFooter {
    unit_result: Option<String>,
    termination: Option<String>,
    watchdog_interrupted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AbnormalTermination {
    Signal,
    NonZeroExit,
}

fn parse_systemd_run_footer(stderr: &str) -> SystemdRunFooter {
    let lines: Vec<&str> = stderr.lines().collect();
    let result_idx = lines
        .iter()
        .rposition(|line| line.trim().starts_with("Finished with result:"));
    let scan_start = result_idx.unwrap_or_else(|| lines.len().saturating_sub(10));

    let mut unit_result = None;
    let mut termination = None;
    let mut watchdog_interrupted = false;

    for line in &lines[scan_start..] {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Finished with result:") {
            unit_result = Some(val.trim().to_string());
        } else if let Some(val) = trimmed.strip_prefix("Main processes terminated with:") {
            termination = Some(val.trim().to_string());
        } else if trimmed == WATCHDOG_INTERRUPTED_MARKER {
            watchdog_interrupted = true;
        }
    }

    SystemdRunFooter {
        unit_result,
        termination,
        watchdog_interrupted,
    }
}

fn classify_termination(term: &str) -> Option<AbnormalTermination> {
    let mut code: Option<&str> = None;
    let mut status_num: Option<u32> = None;

    for token in term.split(|c: char| c == ',' || c == '/' || c.is_whitespace()) {
        if let Some(val) = token.strip_prefix("code=") {
            code = Some(val);
        } else if let Some(val) = token.strip_prefix("status=") {
            status_num = val.parse::<u32>().ok();
        }
    }

    if matches!(code, Some("killed" | "dumped")) {
        return Some(AbnormalTermination::Signal);
    }
    if matches!(status_num, Some(n) if n != 0) {
        return Some(AbnormalTermination::NonZeroExit);
    }
    None
}

fn is_metadata_or_hint_line(line: &str) -> bool {
    line.is_empty()
        || line == WATCHDOG_INTERRUPTED_MARKER
        || line.starts_with("PLUTO_")
        || line.starts_with("hint:")
        || line.starts_with("Running as unit:")
        || line.starts_with("Finished with result:")
        || line.starts_with("Main processes terminated with:")
        || line.starts_with("Service runtime:")
        || line.starts_with("CPU time consumed:")
        || line.starts_with("Memory peak:")
        || line.starts_with("IO Bytes:")
}

fn extract_meaningful_failure_line(text: &str) -> Option<&str> {
    let units_failed = text.lines().rev().map(str::trim).find(|line| {
        !is_metadata_or_hint_line(line)
            && line.to_ascii_lowercase().contains("the following units failed")
    });
    if units_failed.is_some() {
        return units_failed;
    }
    let error_line = text.lines().rev().map(str::trim).find(|line| {
        if is_metadata_or_hint_line(line) {
            return false;
        }
        let lower = line.to_ascii_lowercase();
        lower.contains("error:")
            || lower.contains("failed:")
            || lower.contains("fatal:")
            || lower.contains("pam ")
            || lower.contains("module is unknown")
            || lower.contains("permission denied")
            || lower.contains("connection ")
    });
    error_line.or_else(|| {
        text.lines()
            .rev()
            .map(str::trim)
            .find(|line| !is_metadata_or_hint_line(line))
    })
}

/// Builds the remote pre-flight inspection script.
pub fn build_preflight_cmd(watch_units: &[String]) -> String {
    build_preflight_cmd_for(CURRENT_SYSTEM_LINK, SYSTEM_PROFILE, BOOT_ID_PATH, watch_units)
}

fn build_preflight_cmd_for(
    current_link: &str,
    profile_link: &str,
    boot_id_path: &str,
    watch_units: &[String],
) -> String {
    let mut parts = vec![
        format!(
            "echo \"CURRENT_SYSTEM=$(readlink -f {} 2>/dev/null || true)\"",
            shell_quote(current_link)
        ),
        format!(
            "echo \"PROFILE_SYSTEM=$(readlink -f {} 2>/dev/null || true)\"",
            shell_quote(profile_link)
        ),
        format!(
            "echo \"BOOT_ID=$(cat {} 2>/dev/null || true)\"",
            shell_quote(boot_id_path)
        ),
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
    let mut boot_id = String::new();
    let mut boot_avail_kib = 0u64;

    for line in stdout.lines() {
        if let Some(v) = line.strip_prefix("CURRENT_SYSTEM=") {
            current_system = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("PROFILE_SYSTEM=") {
            profile_system = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("BOOT_ID=") {
            boot_id = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("BOOT_AVAIL_KIB=") {
            boot_avail_kib = v.trim().parse().unwrap_or(0);
        }
    }

    let snapshot = parse_systemd_snapshot(stdout);
    let baseline = snapshot_to_baseline(&snapshot);

    PreflightInfo {
        current_system,
        profile_system,
        boot_id,
        boot_avail_kib,
        baseline,
    }
}

fn safe_rm_lock_held(lock_path: &str, run_id: &str) -> String {
    let needle = format!("\"run_id\":\"{run_id}\"");
    format!(
        "if [ -e {lock} ] && grep -Fq {needle} {lock} 2>/dev/null; then rm -f {lock}; fi",
        lock = shell_quote(lock_path),
        needle = shell_quote(&needle),
    )
}

fn safe_rm_lock_unlocked(lock_path: &str, run_id: &str) -> String {
    let needle = format!("\"run_id\":\"{run_id}\"");
    format!(
        "if [ -e {lock} ]; then (exec 9<{lock}; flock -n 9 && grep -Fq {needle} {lock} 2>/dev/null && rm -f {lock}) 2>/dev/null || true; fi",
        lock = shell_quote(lock_path),
        needle = shell_quote(&needle),
    )
}

fn bounded_cmd(timeout_secs: u64, cmd: &str) -> String {
    format!(
        "if command -v timeout >/dev/null 2>&1; then \
           timeout -k 5 {timeout_secs} {cmd}; \
         else \
           {cmd}; \
         fi"
    )
}

fn bounded_switch_cmd(prev_system: &str, timeout_secs: u64, log_path: &str) -> String {
    let cmd = format!(
        "{}/bin/switch-to-configuration test",
        shell_quote(prev_system)
    );
    format!(
        "({}) >{} 2>&1",
        bounded_cmd(timeout_secs, &cmd),
        shell_quote(log_path)
    )
}

fn profile_restore_snippet(
    paths: &TxPaths,
    restore_profile: &str,
    log_path: Option<&str>,
) -> String {
    if restore_profile.is_empty() {
        return "restore_rc=0".to_string();
    }
    let set_cmd = format!(
        "nix-env -p {} --set {}",
        shell_quote(&paths.system_profile),
        shell_quote(restore_profile)
    );
    let boot_cmd = format!(
        "{}/bin/switch-to-configuration boot",
        shell_quote(restore_profile)
    );
    let redir = match log_path {
        Some(log) => format!(" >>{} 2>&1", shell_quote(log)),
        None => String::new(),
    };
    format!(
        "restore_rc=0; \
         cur_prof=$(readlink -f {sys_prof} 2>/dev/null || true); \
         if [ -e {dirty} ] || ( [ -n \"$cur_prof\" ] && [ \"$cur_prof\" != {restore_prof} ] ); then \
           ( ({set_bounded}){redir} && ({boot_bounded}){redir} ); \
           restore_rc=$?; \
           if [ \"$restore_rc\" -eq 0 ]; then rm -f {dirty}; fi; \
         fi",
        sys_prof = shell_quote(&paths.system_profile),
        dirty = shell_quote(&paths.boot_dirty),
        restore_prof = shell_quote(restore_profile),
        set_bounded = bounded_cmd(PROFILE_SET_TIMEOUT_SECS, &set_cmd),
        boot_bounded = bounded_cmd(BOOT_INSTALL_TIMEOUT_SECS, &boot_cmd),
    )
}

/// Builds the watchdog shell script executed inside `pluto-watchdog-<tx_id>.service`.
pub fn build_watchdog_script(opts: &WatchdogScriptOpts<'_>) -> String {
    let paths = opts.paths;
    let bounded_switch = bounded_switch_cmd(
        opts.prev_system,
        opts.rollback_timeout_secs,
        &paths.rollback_log,
    );
    let restore_boot = profile_restore_snippet(paths, opts.restore_profile, Some(&paths.rollback_log));
    let safe_rm_lock = safe_rm_lock_held(&paths.lock_path, opts.run_id);

    // keep confirm_lock, confirmed, and ok markers intact until controller cleans up
    format!(
        "export PATH={path}; \
         exec 9>>{lock}; \
         flock -n 9 || exit 42; \
         printf '%s\\n' {lock_json} > {lock}; \
         : > {armed}; \
         sleep {timeout_secs}; \
         exec 8>>{confirm_lock}; \
         flock 8 || exit 75; \
         if [ -e {confirmed} ] && [ ! -e {dirty} ]; then \
           rm -f {armed}; \
           {safe_rm_lock}; \
           exit 0; \
         fi; \
         if [ -e {ok} ] && [ ! -e {dirty} ]; then \
           rm -f {armed}; \
           {safe_rm_lock}; \
           exit 0; \
         fi; \
         : > {started}; \
         rm -f {ok} {failed} {log}; \
         systemctl stop {activate_unit} 2>/dev/null || true; \
         {bounded_switch}; \
         rb_rc=$?; \
         {restore_boot}; \
         if [ \"$rb_rc\" -eq 0 ] && [ \"$restore_rc\" -ne 0 ]; then rb_rc=$restore_rc; fi; \
         if [ -s {log} ]; then \
           cat {log} >&2; \
           printf '\\n' >&2; \
         fi; \
         rm -f {started}; \
         if [ \"$rb_rc\" -eq 0 ] && [ ! -e {dirty} ]; then \
           : > {ok}; \
         else \
           printf 'watchdog:%s\\n' \"$rb_rc\" > {failed}; \
         fi; \
         rm -f {armed}; \
         {safe_rm_lock}; \
         exit \"$rb_rc\"",
        path = shell_quote(opts.path_env),
        lock = shell_quote(&paths.lock_path),
        lock_json = shell_quote(opts.lock_json),
        armed = shell_quote(&paths.armed),
        timeout_secs = opts.timeout_secs,
        confirm_lock = shell_quote(&paths.confirm_lock),
        confirmed = shell_quote(&paths.confirmed),
        dirty = shell_quote(&paths.boot_dirty),
        ok = shell_quote(&paths.rolledback_ok),
        failed = shell_quote(&paths.rolledback_failed),
        log = shell_quote(&paths.rollback_log),
        started = shell_quote(&paths.rollback_started),
        activate_unit = shell_quote(&paths.activate_unit),
    )
}

/// Builds the privileged controller rollback script serialized with the watchdog lock.
pub fn build_controller_rollback_script(opts: &ControllerRollbackOpts<'_>) -> String {
    let paths = opts.paths;
    let bounded_switch = bounded_switch_cmd(
        opts.prev_system,
        opts.rollback_timeout_secs,
        &paths.rollback_log,
    );
    let restore_boot = profile_restore_snippet(paths, opts.restore_profile, Some(&paths.rollback_log));
    let rm_lock_held = safe_rm_lock_held(&paths.lock_path, opts.run_id);
    let rm_lock_free = safe_rm_lock_unlocked(&paths.lock_path, opts.run_id);

    // redirect rollback output to rollback_log and ignore SIGPIPE so SSH drops cannot abort it
    format!(
        "export PATH={path}; \
         trap '' PIPE; \
         exec 8>>{confirm_lock}; \
         flock -w {lock_wait} 8 || exit 75; \
         if [ -e {confirmed} ] && [ ! -e {dirty} ]; then \
           echo {already_committed}; \
           systemctl stop {watchdog_unit} 2>/dev/null || true; \
           systemctl reset-failed {watchdog_unit} {activate_unit} 2>/dev/null || true; \
           rm -f {armed} {started} {failed} {ok}; \
           {rm_lock_free}; \
           echo {done_zero}; \
           exit 0; \
         fi; \
         if [ -e {ok} ] && [ ! -e {dirty} ]; then \
           echo {wd_ok}; \
           systemctl stop {watchdog_unit} 2>/dev/null || true; \
           systemctl reset-failed {watchdog_unit} {activate_unit} 2>/dev/null || true; \
           rm -f {armed} {started} {failed}; \
           {rm_lock_free}; \
           echo {done_zero}; \
           exit 0; \
         fi; \
         wd_finished=0; \
         if [ -e {failed} ]; then \
           raw_fail=$(cat {failed} 2>/dev/null || echo unknown); \
           case \"$raw_fail\" in \
             watchdog:*) wd_rc=${{raw_fail#watchdog:}}; wd_finished=1 ;; \
             controller:*) wd_rc='' ;; \
             *) wd_rc=\"$raw_fail\"; wd_finished=1 ;; \
           esac; \
           if [ -n \"$wd_rc\" ]; then \
             printf '%s%s\\n' {wd_failed_prefix} \"$wd_rc\" >&2; \
             if [ -s {log} ]; then cat {log} >&2; printf '\\n' >&2; fi; \
             echo {wd_log_end} >&2; \
           fi; \
           rm -f {failed} {log}; \
         elif [ -e {started} ]; then \
           wd_finished=1; \
           echo {wd_incomplete} >&2; \
           if [ -s {log} ]; then cat {log} >&2; printf '\\n' >&2; fi; \
           echo {wd_log_end} >&2; \
           rm -f {started} {log}; \
         fi; \
         wd_active=0; \
         if [ \"$wd_finished\" -eq 0 ] && systemctl is-active --quiet {watchdog_unit} 2>/dev/null; then \
           wd_active=1; \
         else \
           exec 9>>{lock}; \
           flock -n 9 || {{ echo {lock_taken} >&2; printf '%s42\\n' {done_prefix}; exit 42; }}; \
           printf '%s\\n' {lock_json} > {lock}; \
         fi; \
         : > {started}; \
         systemctl stop {activate_unit} 2>/dev/null || true; \
         rm -f {ok}; \
         {bounded_switch}; \
         rc=$?; \
         {restore_boot}; \
         if [ \"$rc\" -eq 0 ] && [ \"$restore_rc\" -ne 0 ]; then rc=$restore_rc; fi; \
         if [ -s {log} ]; then \
           cat {log} >&2; \
           printf '\\n' >&2; \
         fi; \
         rm -f {started}; \
         if [ \"$rc\" -eq 0 ] && [ ! -e {dirty} ]; then \
           : > {ok}; \
           systemctl stop {watchdog_unit} 2>/dev/null || true; \
           systemctl reset-failed {watchdog_unit} {activate_unit} 2>/dev/null || true; \
           rm -f {armed}; \
           if [ \"$wd_active\" -eq 1 ]; then {rm_lock_free}; else {rm_lock_held}; fi; \
         else \
           rm -f {ok}; \
           printf 'controller:%s\\n' \"$rc\" > {failed}; \
           if [ \"$wd_active\" -eq 0 ]; then \
             systemctl reset-failed {watchdog_unit} {activate_unit} 2>/dev/null || true; \
             {rm_lock_held}; \
           fi; \
         fi; \
         printf '%s%s\\n' {done_prefix} \"$rc\"; \
         exit \"$rc\"",
        path = shell_quote(opts.path_env),
        confirm_lock = shell_quote(&paths.confirm_lock),
        lock_wait = opts.lock_wait_secs,
        confirmed = shell_quote(&paths.confirmed),
        already_committed = shell_quote(ALREADY_COMMITTED_MARKER),
        ok = shell_quote(&paths.rolledback_ok),
        dirty = shell_quote(&paths.boot_dirty),
        wd_ok = shell_quote(WATCHDOG_ROLLBACK_OK_MARKER),
        watchdog_unit = shell_quote(&paths.watchdog_unit),
        activate_unit = shell_quote(&paths.activate_unit),
        armed = shell_quote(&paths.armed),
        started = shell_quote(&paths.rollback_started),
        failed = shell_quote(&paths.rolledback_failed),
        done_zero = shell_quote(&format!("{CONTROLLER_ROLLBACK_DONE_PREFIX}0")),
        wd_failed_prefix = shell_quote(WATCHDOG_ROLLBACK_FAILED_PREFIX),
        log = shell_quote(&paths.rollback_log),
        wd_log_end = shell_quote(WATCHDOG_ROLLBACK_LOG_END_MARKER),
        wd_incomplete = shell_quote(WATCHDOG_ROLLBACK_INCOMPLETE_MARKER),
        lock = shell_quote(&paths.lock_path),
        lock_taken = shell_quote(LOCK_TAKEN_MARKER),
        lock_json = shell_quote(opts.lock_json),
        done_prefix = shell_quote(CONTROLLER_ROLLBACK_DONE_PREFIX),
    )
}

/// Builds the privileged commit script serialized with the watchdog confirmation lock.
pub fn build_commit_script(opts: &CommitScriptOpts<'_>) -> String {
    let paths = opts.paths;
    let rm_lock_free = safe_rm_lock_unlocked(&paths.lock_path, opts.run_id);
    let cleanup = paths.cleanup_keeping_confirmed_quoted();
    let commit_body = if opts.is_switch {
        let set_cmd = format!(
            "nix-env -p {} --set {}",
            shell_quote(&paths.system_profile),
            shell_quote(opts.new_system)
        );
        let boot_cmd = format!(
            "{}/bin/switch-to-configuration boot",
            shell_quote(opts.new_system)
        );
        let restore_boot = profile_restore_snippet(
            paths,
            opts.restore_profile.unwrap_or(""),
            Some(&paths.rollback_log),
        );
        format!(
            ": > {dirty}; \
             rm -f {log}; \
             ( ({set_bounded}) >{log} 2>&1 && ({boot_bounded}) >>{log} 2>&1 ); \
             rc=$?; \
             if [ \"$rc\" -eq 0 ]; then \
               if [ -s {log} ]; then cat {log} >&2; printf '\\n' >&2; fi; \
               rm -f {dirty}; \
               : > {confirmed}; \
               systemctl stop {watchdog_unit} 2>/dev/null || true; \
               systemctl reset-failed {watchdog_unit} {activate_unit} 2>/dev/null || true; \
               rm -f {cleanup}; \
               {rm_lock_free}; \
               exit 0; \
             fi; \
             {restore_boot}; \
             if [ -s {log} ]; then cat {log} >&2; printf '\\n' >&2; fi; \
             printf '%sboot_rc=%s:restore_rc=%s\\n' {commit_failed} \"$rc\" \"$restore_rc\" >&2; \
             exit \"$rc\"",
            dirty = shell_quote(&paths.boot_dirty),
            log = shell_quote(&paths.rollback_log),
            set_bounded = bounded_cmd(PROFILE_SET_TIMEOUT_SECS, &set_cmd),
            boot_bounded = bounded_cmd(BOOT_INSTALL_TIMEOUT_SECS, &boot_cmd),
            confirmed = shell_quote(&paths.confirmed),
            watchdog_unit = shell_quote(&paths.watchdog_unit),
            activate_unit = shell_quote(&paths.activate_unit),
            commit_failed = shell_quote(COMMIT_FAILED_PREFIX),
        )
    } else {
        format!(
            ": > {confirmed}; \
             systemctl stop {watchdog_unit} 2>/dev/null || true; \
             systemctl reset-failed {watchdog_unit} {activate_unit} 2>/dev/null || true; \
             rm -f {cleanup}; \
             {rm_lock_free}; \
             exit 0",
            confirmed = shell_quote(&paths.confirmed),
            watchdog_unit = shell_quote(&paths.watchdog_unit),
            activate_unit = shell_quote(&paths.activate_unit),
        )
    };

    format!(
        "export PATH={path}; \
         trap '' PIPE; \
         exec 8>>{confirm_lock}; \
         flock -w {lock_wait} 8 || exit 75; \
         if [ -e {confirmed} ] && [ ! -e {dirty} ]; then \
           exit 0; \
         fi; \
         if [ -e {ok} ] && [ ! -e {dirty} ]; then \
           echo {already_ok}; \
           exit 0; \
         fi; \
         if [ -e {failed} ] || [ -e {started} ] || [ -e {dirty} ]; then \
           echo {already_failed}; \
           exit 1; \
         fi; \
         {commit_body}",
        path = shell_quote(opts.path_env),
        confirm_lock = shell_quote(&paths.confirm_lock),
        lock_wait = opts.lock_wait_secs,
        confirmed = shell_quote(&paths.confirmed),
        ok = shell_quote(&paths.rolledback_ok),
        dirty = shell_quote(&paths.boot_dirty),
        already_ok = shell_quote(ALREADY_ROLLED_BACK_OK_MARKER),
        failed = shell_quote(&paths.rolledback_failed),
        started = shell_quote(&paths.rollback_started),
        already_failed = shell_quote(ALREADY_ROLLED_BACK_FAILED_MARKER),
    )
}

/// Parses stdout and stderr produced by `build_controller_rollback_script`.
pub fn parse_controller_rollback_output(
    exit_code: i32,
    stdout: &str,
    stderr: &str,
) -> ControllerRollbackReport {
    let script_reached = stdout
        .lines()
        .any(|l| l.trim().starts_with(CONTROLLER_ROLLBACK_DONE_PREFIX));
    let already_committed = stdout
        .lines()
        .any(|l| l.trim() == ALREADY_COMMITTED_MARKER);
    let watchdog_succeeded = stdout
        .lines()
        .any(|l| l.trim() == WATCHDOG_ROLLBACK_OK_MARKER);
    let lock_taken = stderr.lines().any(|l| l.trim() == LOCK_TAKEN_MARKER);

    let mut watchdog_failed_code = None;
    let mut watchdog_incomplete = false;
    let mut in_wd_log = false;
    let mut wd_lines = Vec::new();
    let mut retry_lines = Vec::new();

    for line in stderr.lines() {
        let trimmed = line.trim();
        if let Some(code) = trimmed.strip_prefix(WATCHDOG_ROLLBACK_FAILED_PREFIX) {
            watchdog_failed_code = Some(code.trim().to_string());
            in_wd_log = true;
            continue;
        }
        if trimmed == WATCHDOG_ROLLBACK_INCOMPLETE_MARKER {
            watchdog_incomplete = true;
            in_wd_log = true;
            continue;
        }
        if trimmed == WATCHDOG_ROLLBACK_LOG_END_MARKER {
            in_wd_log = false;
            continue;
        }
        if in_wd_log {
            wd_lines.push(line);
        } else if !is_metadata_or_hint_line(trimmed) {
            retry_lines.push(line);
        }
    }

    ControllerRollbackReport {
        script_reached,
        already_committed,
        watchdog_succeeded,
        watchdog_failed_code,
        watchdog_incomplete,
        lock_taken,
        watchdog_log: wd_lines.join("\n").trim().to_string(),
        retry_log: retry_lines.join("\n").trim().to_string(),
        exit_code,
    }
}

fn parse_commit_failed_marker(stderr: &str) -> Option<(String, String)> {
    for line in stderr.lines().rev() {
        if let Some(rest) = line.trim().strip_prefix(COMMIT_FAILED_PREFIX)
            && let Some((boot_part, restore_part)) = rest.split_once(':')
            && let Some(boot_rc) = boot_part.strip_prefix("boot_rc=")
            && let Some(restore_rc) = restore_part.strip_prefix("restore_rc=")
        {
            return Some((boot_rc.trim().to_string(), restore_rc.trim().to_string()));
        }
    }
    None
}

fn format_boot_commit_failure(label: &str, exit_code: i32, stderr: &str) -> String {
    let restore_note = parse_commit_failed_marker(stderr).map(|(_, restore_rc)| {
        if restore_rc == "0" {
            "previous boot generation restored".to_string()
        } else {
            format!("bootloader restore failed with {restore_rc}")
        }
    });
    let base = match restore_note {
        Some(note) => format!("{label} exited with {exit_code} ({note})"),
        None => format!("{label} exited with {exit_code}"),
    };
    match extract_meaningful_failure_line(stderr) {
        Some(line) => format!("{base}: {line}"),
        None => base,
    }
}

struct RecoveryProbeOpts<'a> {
    paths: &'a TxPaths,
    expected_system: &'a str,
    expected_profile: Option<&'a str>,
    prev_boot_id: &'a str,
    require_marker: bool,
    path_env: &'a str,
}

fn build_recovery_probe_cmd(opts: &RecoveryProbeOpts<'_>) -> String {
    let paths = opts.paths;
    let require_block = if opts.require_marker {
        format!(
            "if [ ! -e {ok} ] && [ \"$rebooted\" -eq 0 ]; then \
               if [ \"$lock_held\" -eq 1 ] || [ \"$wd_state\" = 'active' ] || [ \"$wd_state\" = 'activating' ]; then \
                 echo {waiting}; exit 5; \
               fi; \
               printf '%sWATCHDOG_INACTIVE:%s\\n' {prefix} \"$cur\"; exit 7; \
             fi; ",
            ok = shell_quote(&paths.rolledback_ok),
            waiting = shell_quote(&format!("{PROBE_PREFIX}WAITING_WATCHDOG")),
            prefix = shell_quote(PROBE_PREFIX),
        )
    } else {
        String::new()
    };

    let profile_block = match opts.expected_profile {
        Some(prof) if !prof.is_empty() => format!(
            "if [ \"$prof\" != {expected_prof} ]; then \
               printf '%sPROFILE_MISMATCH:%s\\n' {prefix} \"$prof\"; exit 8; \
             fi; ",
            expected_prof = shell_quote(prof),
            prefix = shell_quote(PROBE_PREFIX),
        ),
        _ => String::new(),
    };

    format!(
        "export PATH={path}; \
         cur=$(readlink -f {cur_link} 2>/dev/null || true); \
         prof=$(readlink -f {sys_prof} 2>/dev/null || true); \
         bid=$(cat {boot_id_path} 2>/dev/null || true); \
         wd_state=$(systemctl show -p ActiveState --value {wd_unit} 2>/dev/null || echo inactive); \
         dirty=0; [ -e {dirty} ] && dirty=1; \
         lock_held=0; \
         if [ -e {confirm_lock} ]; then \
           if ! (exec 8<{confirm_lock}; flock -n 8) 2>/dev/null; then lock_held=1; fi; \
         fi; \
         if [ -e {started} ]; then \
           if [ \"$lock_held\" -eq 1 ] || [ \"$wd_state\" = 'active' ] || [ \"$wd_state\" = 'activating' ]; then \
             echo {in_progress}; exit 4; \
           fi; \
           printf '%sSTALE_STARTED:%s\\n' {prefix} \"$cur\"; \
           if [ -s {log} ]; then cat {log}; printf '\\n'; fi; \
           exit 6; \
         fi; \
         if [ -e {failed} ]; then \
           raw_fail=$(cat {failed} 2>/dev/null || echo unknown); \
           printf '%sROLLBACK_FAILED\\t%s\\t%s\\t%s\\t%s\\t%s\\n' {prefix} \"$raw_fail\" \"$wd_state\" \"$cur\" \"$prof\" \"$dirty\"; \
           if [ -s {log} ]; then cat {log}; printf '\\n'; fi; \
           exit 3; \
         fi; \
         if [ \"$dirty\" -eq 1 ]; then \
           echo {boot_dirty}; exit 9; \
         fi; \
         if [ -e {confirmed} ]; then \
           if [ \"$lock_held\" -eq 1 ]; then echo {in_progress}; exit 4; fi; \
           echo {already_committed}; exit 0; \
         fi; \
         rebooted=0; \
         if [ -n {prev_bid} ] && [ -n \"$bid\" ] && [ \"$bid\" != {prev_bid} ]; then rebooted=1; fi; \
         {require_block}\
         if [ \"$cur\" != {expected} ]; then \
           printf '%sMISMATCH:%s\\n' {prefix} \"$cur\"; exit 2; \
         fi; \
         {profile_block}\
         echo {recovered}; \
         exit 0",
        path = shell_quote(opts.path_env),
        cur_link = shell_quote(&paths.current_system_link),
        sys_prof = shell_quote(&paths.system_profile),
        boot_id_path = shell_quote(&paths.boot_id_path),
        wd_unit = shell_quote(&paths.watchdog_unit),
        dirty = shell_quote(&paths.boot_dirty),
        confirm_lock = shell_quote(&paths.confirm_lock),
        started = shell_quote(&paths.rollback_started),
        in_progress = shell_quote(&format!("{PROBE_PREFIX}IN_PROGRESS")),
        prefix = shell_quote(PROBE_PREFIX),
        log = shell_quote(&paths.rollback_log),
        failed = shell_quote(&paths.rolledback_failed),
        boot_dirty = shell_quote(&format!("{PROBE_PREFIX}BOOT_DIRTY")),
        confirmed = shell_quote(&paths.confirmed),
        already_committed = shell_quote(&format!("{PROBE_PREFIX}ALREADY_COMMITTED")),
        prev_bid = shell_quote(opts.prev_boot_id),
        expected = shell_quote(opts.expected_system),
        recovered = shell_quote(&format!("{PROBE_PREFIX}RECOVERED")),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecoveryProbe {
    Recovered,
    AlreadyCommitted,
    InProgress,
    WaitingWatchdog,
    BootDirty,
    RollbackFailed {
        actor: String,
        code: String,
        watchdog_active: bool,
        current_system: String,
        profile_system: String,
        boot_dirty: bool,
        log: String,
    },
    WatchdogDead {
        message: String,
        log: String,
    },
    ProfileMismatch(String),
    Mismatch(String),
    Unreachable(String),
}

fn parse_recovery_probe_output(
    exit_code: i32,
    stdout: &str,
    stderr: &str,
    expected_system: &str,
) -> RecoveryProbe {
    let mut lines = stdout.lines();
    let first = lines.next().map(str::trim).unwrap_or("");
    let rest = lines.collect::<Vec<_>>().join("\n").trim().to_string();

    if let Some(tag) = first.strip_prefix(PROBE_PREFIX) {
        if tag == "RECOVERED" && exit_code == 0 {
            return RecoveryProbe::Recovered;
        }
        if tag == "ALREADY_COMMITTED" && exit_code == 0 {
            return RecoveryProbe::AlreadyCommitted;
        }
        if let Some(meta) = tag.strip_prefix("ROLLBACK_FAILED\t") {
            let cols: Vec<&str> = meta.split('\t').collect();
            let raw_fail = cols.first().copied().unwrap_or("unknown");
            let (actor, code) = match raw_fail.split_once(':') {
                Some((a, c)) => (a.trim().to_string(), c.trim().to_string()),
                None => ("watchdog".to_string(), raw_fail.trim().to_string()),
            };
            let wd_state = cols.get(1).copied().unwrap_or("inactive").trim();
            return RecoveryProbe::RollbackFailed {
                actor,
                code,
                watchdog_active: matches!(wd_state, "active" | "activating"),
                current_system: cols.get(2).copied().unwrap_or("").trim().to_string(),
                profile_system: cols.get(3).copied().unwrap_or("").trim().to_string(),
                boot_dirty: cols.get(4).copied().unwrap_or("0").trim() == "1",
                log: rest,
            };
        }
        if tag == "IN_PROGRESS" {
            return RecoveryProbe::InProgress;
        }
        if tag == "WAITING_WATCHDOG" {
            return RecoveryProbe::WaitingWatchdog;
        }
        if tag == "BOOT_DIRTY" {
            return RecoveryProbe::BootDirty;
        }
        if tag.starts_with("STALE_STARTED:") {
            return RecoveryProbe::WatchdogDead {
                message: "host rollback process exited before finishing".to_string(),
                log: rest,
            };
        }
        if tag.starts_with("WATCHDOG_INACTIVE:") {
            return RecoveryProbe::WatchdogDead {
                message: "host watchdog is inactive without rollback completion marker".to_string(),
                log: String::new(),
            };
        }
        if let Some(cur) = tag.strip_prefix("MISMATCH:") {
            let cur = if cur.is_empty() { "unknown" } else { cur };
            return RecoveryProbe::Mismatch(format!(
                "/run/current-system is {cur} instead of {expected_system}"
            ));
        }
        if let Some(prof) = tag.strip_prefix("PROFILE_MISMATCH:") {
            let prof = if prof.is_empty() { "unknown" } else { prof };
            return RecoveryProbe::ProfileMismatch(format!(
                "system profile is {prof} instead of expected previous profile"
            ));
        }
    }

    let detail = extract_meaningful_failure_line(stderr).unwrap_or("");
    if detail.is_empty() {
        RecoveryProbe::Unreachable(format!("fresh SSH exited with {exit_code}"))
    } else {
        RecoveryProbe::Unreachable(format!("fresh SSH exited with {exit_code}: {detail}"))
    }
}

fn format_rollback_failure_note(actor: &str, code: &str, log: &str) -> String {
    let label = if actor == "controller" {
        "controller rollback"
    } else {
        "watchdog rollback"
    };
    match extract_meaningful_failure_line(log) {
        Some(line) => format!("{label} failed with exit {code}: {line}"),
        None => format!("{label} failed with exit {code}"),
    }
}

fn format_retry_note(exit_code: i32, lock_taken: bool, retry_log: &str) -> String {
    if lock_taken {
        "controller retry skipped because another deployment holds the lock".to_string()
    } else if exit_code == 0 {
        "controller retry succeeded".to_string()
    } else {
        match extract_meaningful_failure_line(retry_log) {
            Some(line) => format!("controller retry exited with {exit_code}: {line}"),
            None => format!("controller retry exited with {exit_code}"),
        }
    }
}

fn enrich_rollback_reason(base_reason: &str, report: &ControllerRollbackReport) -> String {
    if let Some(code) = report.watchdog_failed_code.as_deref() {
        let wd_note = format_rollback_failure_note("watchdog", code, &report.watchdog_log);
        let retry_note = format_retry_note(report.exit_code, report.lock_taken, &report.retry_log);
        return format!("{base_reason} ({wd_note}; {retry_note})");
    }
    if report.watchdog_incomplete {
        let retry_note = format_retry_note(report.exit_code, report.lock_taken, &report.retry_log);
        return format!("{base_reason} (watchdog rollback did not finish; {retry_note})");
    }
    if report.lock_taken {
        return format!(
            "{base_reason} (controller rollback skipped because another deployment holds the lock)"
        );
    }
    if report.script_reached && report.exit_code != 0 {
        return match extract_meaningful_failure_line(&report.retry_log) {
            Some(line) => format!(
                "{base_reason} (controller rollback exited with {}: {line})",
                report.exit_code
            ),
            None => format!(
                "{base_reason} (controller rollback exited with {})",
                report.exit_code
            ),
        };
    }
    base_reason.to_string()
}

struct ActivateEnv {
    paths_override: Option<TxPaths>,
    path_env: String,
}

impl Default for ActivateEnv {
    fn default() -> Self {
        Self {
            paths_override: None,
            path_env: WATCHDOG_PATH_ENV.to_string(),
        }
    }
}

impl ActivateEnv {
    fn paths_for(&self, tx_id: &str) -> TxPaths {
        self.paths_override
            .clone()
            .unwrap_or_else(|| TxPaths::new(tx_id))
    }
}

/// Activates `req.new_system` on the target host with locking, magic rollback, and health checks.
pub async fn activate_host(
    ssh: &SshClient,
    req: &ActivateRequest,
    events: &EventSender,
) -> Result<ActivateOutcome, ActivateError> {
    activate_host_with_env(ssh, req, events, ActivateEnv::default()).await
}

async fn activate_host_with_env(
    ssh: &SshClient,
    req: &ActivateRequest,
    events: &EventSender,
    env: ActivateEnv,
) -> Result<ActivateOutcome, ActivateError> {
    let isolated_ssh = ssh.with_isolated_process_group();
    let res = activate_host_inner(&isolated_ssh, req, events, env).await;
    if let Err(ref err) = res
        && !matches!(
            err,
            ActivateError::LockHeld { .. } | ActivateError::RollbackFailed { .. }
        )
    {
        events.emit(PlutoEvent::HostPhase {
            host: req.host_name.clone(),
            phase: HostPhase::Failed,
            detail: Some(err.to_string()),
        });
    }
    res
}

async fn activate_host_inner(
    ssh: &SshClient,
    req: &ActivateRequest,
    events: &EventSender,
    env: ActivateEnv,
) -> Result<ActivateOutcome, ActivateError> {
    let tx_id = sanitize_tx_id(&format!("{}-{}", req.run_id, req.host_name));
    let paths = env.paths_for(&tx_id);
    let preflight = run_preflight(ssh, req, &paths, events).await?;
    let session = ActivateSession {
        ssh,
        req,
        preflight: &preflight,
        paths,
        path_env: env.path_env,
        events,
    };

    if req.action == ApplyAction::DryRun {
        return session.activate_dry_run().await;
    }

    if req.action == ApplyAction::Boot {
        return session.activate_boot_only().await;
    }

    if req.no_rollback || !req.rollback_cfg.enable {
        return session.activate_without_watchdog().await;
    }

    session.activate_with_watchdog().await
}

async fn run_preflight(
    ssh: &SshClient,
    req: &ActivateRequest,
    paths: &TxPaths,
    events: &EventSender,
) -> Result<PreflightInfo, ActivateError> {
    let cmd = build_preflight_cmd_for(
        &paths.current_system_link,
        &paths.system_profile,
        &paths.boot_id_path,
        &req.watch_units,
    );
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

    if !matches!(req.action, ApplyAction::Test | ApplyAction::DryRun)
        && info.boot_avail_kib < MIN_BOOT_FREE_KIB
    {
        return Err(ActivateError::InsufficientBootSpace {
            host: req.host_name.clone(),
            avail_kib: info.boot_avail_kib,
            required_kib: MIN_BOOT_FREE_KIB,
        });
    }

    Ok(info)
}

fn build_boot_only_script(
    paths: &TxPaths,
    req: &ActivateRequest,
    restore_profile: &str,
    lock_json: &str,
    path_env: &str,
) -> String {
    let set_cmd = format!(
        "nix-env -p {} --set {}",
        shell_quote(&paths.system_profile),
        shell_quote(&req.new_system)
    );
    let boot_cmd = format!(
        "{}/bin/switch-to-configuration boot",
        shell_quote(&req.new_system)
    );
    let restore = profile_restore_snippet(paths, restore_profile, Some(&paths.rollback_log));
    let safe_rm = safe_rm_lock_held(&paths.lock_path, &req.run_id);
    // redirect output to rollback_log and ignore SIGPIPE so SSH drops cannot abort boot updates
    format!(
        "export PATH={path}; \
         trap '' PIPE; \
         exec 9>>{lock}; flock -n 9 || exit 42; \
         printf '%s\\n' {lock_json} > {lock}; \
         rm -f {log} {confirmed}; \
         : > {dirty}; \
         ( ({set_bounded}) >{log} 2>&1 && ({boot_bounded}) >>{log} 2>&1 ); \
         rc=$?; \
         if [ \"$rc\" -eq 0 ]; then \
           if [ -s {log} ]; then cat {log} >&2; printf '\\n' >&2; fi; \
           rm -f {dirty} {log}; \
           : > {confirmed}; \
           {safe_rm}; \
           exit 0; \
         fi; \
         {restore}; \
         if [ -s {log} ]; then cat {log} >&2; printf '\\n' >&2; fi; \
         printf '%sboot_rc=%s:restore_rc=%s\\n' {commit_failed} \"$rc\" \"$restore_rc\" >&2; \
         rm -f {log}; \
         {safe_rm}; \
         exit \"$rc\"",
        path = shell_quote(path_env),
        lock = shell_quote(&paths.lock_path),
        lock_json = shell_quote(lock_json),
        log = shell_quote(&paths.rollback_log),
        confirmed = shell_quote(&paths.confirmed),
        dirty = shell_quote(&paths.boot_dirty),
        set_bounded = bounded_cmd(PROFILE_SET_TIMEOUT_SECS, &set_cmd),
        boot_bounded = bounded_cmd(BOOT_INSTALL_TIMEOUT_SECS, &boot_cmd),
        commit_failed = shell_quote(COMMIT_FAILED_PREFIX),
    )
}

struct ActivateSession<'a> {
    ssh: &'a SshClient,
    req: &'a ActivateRequest,
    preflight: &'a PreflightInfo,
    paths: TxPaths,
    path_env: String,
    events: &'a EventSender,
}

enum RecoveryTerminal {
    Recovered,
    AlreadyCommitted,
    RollbackFailed {
        actor: String,
        code: String,
        log: String,
    },
    WatchdogDead {
        log: String,
    },
    BootDirty,
    ProfileMismatch,
    TimedOut,
}

struct RecoveryOutcome {
    terminal: RecoveryTerminal,
    elapsed_ms: u64,
    message: String,
}

impl RecoveryOutcome {
    fn is_recovered(&self) -> bool {
        matches!(self.terminal, RecoveryTerminal::Recovered)
    }
}

impl ActivateSession<'_> {
    fn lock_json(&self) -> String {
        serde_json::to_string(&self.req.lock_info).unwrap_or_else(|_| "{}".to_string())
    }

    fn rollback_timeout_secs(&self) -> u64 {
        self.req.rollback_cfg.confirm_timeout_secs.max(60)
    }

    async fn activate_dry_run(&self) -> Result<ActivateOutcome, ActivateError> {
        self.events.emit(PlutoEvent::HostPhase {
            host: self.req.host_name.clone(),
            phase: HostPhase::Activating,
            detail: Some("dry-activating configuration".to_string()),
        });

        let dry_cmd = format!(
            "{}/bin/switch-to-configuration dry-activate",
            shell_quote(&self.req.new_system)
        );
        let cmd = format!(
            "export PATH={path} LC_ALL=C; {bounded}",
            path = shell_quote(&self.path_env),
            bounded = bounded_cmd(DRY_ACTIVATE_TIMEOUT_SECS, &dry_cmd),
        );
        let out = self
            .ssh
            .run_privileged(
                &self.req.target,
                &cmd,
                SshExecOpts {
                    mode: SshMode::Multiplexed,
                    timeout: Some(Duration::from_secs(DRY_ACTIVATE_TIMEOUT_SECS + 15)),
                    stream_logs: true,
                    privileged: true,
                },
            )
            .await?;

        if out.exit_code != 0 {
            let detail = if out.exit_code == 124 {
                format!(
                    "switch-to-configuration dry-activate timed out after {DRY_ACTIVATE_TIMEOUT_SECS}s"
                )
            } else {
                let line = extract_meaningful_failure_line(&out.stderr)
                    .or_else(|| extract_meaningful_failure_line(&out.stdout));
                match line {
                    Some(line) => format!(
                        "switch-to-configuration dry-activate exited with {}: {line}",
                        out.exit_code
                    ),
                    None => format!(
                        "switch-to-configuration dry-activate exited with {}",
                        out.exit_code
                    ),
                }
            };
            return Err(ActivateError::ActivationFailed {
                host: self.req.host_name.clone(),
                detail,
            });
        }

        let raw_diff = collect_dry_activate_lines(&out.stdout, &out.stderr);
        let summary = if raw_diff.is_empty() {
            "dry-activate: no unit changes".to_string()
        } else {
            "dry-activate".to_string()
        };
        let reboot_required =
            check_reboot_required(self.ssh, &self.req.target, &self.req.new_system).await;
        self.events.emit(PlutoEvent::HostDiff {
            host: self.req.host_name.clone(),
            reboot_required,
            summary,
            raw_diff,
        });
        let detail = done_detail(ApplyAction::DryRun, reboot_required);
        self.events.emit(PlutoEvent::HostPhase {
            host: self.req.host_name.clone(),
            phase: HostPhase::Done,
            detail: detail.clone(),
        });
        Ok(ActivateOutcome {
            status: ActivateStatus::Committed,
            previous_system: self.preflight.current_system.clone(),
            reboot_required,
            detail,
        })
    }

    async fn activate_boot_only(&self) -> Result<ActivateOutcome, ActivateError> {
        self.events.emit(PlutoEvent::HostPhase {
            host: self.req.host_name.clone(),
            phase: HostPhase::Activating,
            detail: Some("setting boot generation".to_string()),
        });

        let lock_json = self.lock_json();
        let commit_cmd = build_boot_only_script(
            &self.paths,
            self.req,
            self.preflight.restore_profile(),
            &lock_json,
            &self.path_env,
        );
        let out = match self
            .ssh
            .run_privileged(
                &self.req.target,
                &commit_cmd,
                SshExecOpts {
                    mode: SshMode::Multiplexed,
                    timeout: Some(Duration::from_secs(BOOT_STEP_WORST_SECS * 2 + 30)),
                    stream_logs: true,
                    privileged: true,
                },
            )
            .await
        {
            Ok(out) => out,
            Err(err) => {
                return self.recover_after_boot_only_ssh_error(err.to_string()).await;
            }
        };

        if out.exit_code == 42 {
            return Err(
                read_lock_held_error(self.ssh, self.req, &self.paths.lock_path, self.events).await,
            );
        }
        let has_commit_failed = parse_commit_failed_marker(&out.stderr).is_some();
        if out.exit_code == 255 && !has_commit_failed {
            let reason = extract_meaningful_failure_line(&out.stderr)
                .map(|l| format!("SSH exited with 255: {l}"))
                .unwrap_or_else(|| "SSH connection dropped (exit 255)".to_string());
            return self.recover_after_boot_only_ssh_error(reason).await;
        }
        if out.exit_code != 0 {
            return Err(ActivateError::ActivationFailed {
                host: self.req.host_name.clone(),
                detail: format_boot_commit_failure(
                    "switch-to-configuration boot",
                    out.exit_code,
                    &out.stderr,
                ),
            });
        }

        self.finish_boot_only_committed(SshMode::Multiplexed).await
    }

    async fn cleanup_boot_only_markers(&self, mode: SshMode) {
        let cmd = format!(
            "export PATH={path}; rm -f {confirmed} {log}; {safe_rm}",
            path = shell_quote(&self.path_env),
            confirmed = shell_quote(&self.paths.confirmed),
            log = shell_quote(&self.paths.rollback_log),
            safe_rm = safe_rm_lock_unlocked(&self.paths.lock_path, &self.req.run_id),
        );
        let _ = self
            .ssh
            .run_privileged(
                &self.req.target,
                &cmd,
                SshExecOpts {
                    mode,
                    timeout: Some(Duration::from_secs(10)),
                    stream_logs: false,
                    privileged: true,
                },
            )
            .await;
    }

    async fn finish_boot_only_committed(
        &self,
        cleanup_mode: SshMode,
    ) -> Result<ActivateOutcome, ActivateError> {
        self.cleanup_boot_only_markers(cleanup_mode).await;
        let reboot_required =
            check_reboot_required(self.ssh, &self.req.target, &self.req.new_system).await;
        self.events.emit(PlutoEvent::HostPhase {
            host: self.req.host_name.clone(),
            phase: HostPhase::Done,
            detail: done_detail(ApplyAction::Boot, reboot_required),
        });
        Ok(ActivateOutcome {
            status: ActivateStatus::Committed,
            previous_system: self.preflight.current_system.clone(),
            reboot_required,
            detail: None,
        })
    }

    fn build_boot_only_state_probe_cmd(&self) -> String {
        format!(
            "export PATH={path}; \
             cur=$(readlink -f {cur_link} 2>/dev/null || true); \
             prof=$(readlink -f {sys_prof} 2>/dev/null || true); \
             bid=$(cat {boot_id_path} 2>/dev/null || true); \
             rebooted=0; \
             if [ -n {prev_bid} ] && [ -n \"$bid\" ] && [ \"$bid\" != {prev_bid} ]; then rebooted=1; fi; \
             lock_held=0; \
             if [ -e {lock} ]; then \
               if ! (exec 9<{lock}; flock -n 9) 2>/dev/null; then lock_held=1; fi; \
             fi; \
             if [ \"$lock_held\" -eq 1 ]; then echo 'STATE=IN_PROGRESS'; \
             elif [ -e {dirty} ]; then echo 'STATE=BOOT_DIRTY'; \
             elif [ -e {confirmed} ] || ( [ \"$rebooted\" -eq 1 ] && [ \"$cur\" = {new} ] && [ \"$prof\" = {new} ] ); then echo 'STATE=COMMITTED'; \
             elif [ -n {prev_prof} ] && [ \"$prof\" = {prev_prof} ]; then echo 'STATE=RESTORED'; \
             else printf 'STATE=UNKNOWN:%s\\n' \"$prof\"; fi",
            path = shell_quote(&self.path_env),
            cur_link = shell_quote(&self.paths.current_system_link),
            sys_prof = shell_quote(&self.paths.system_profile),
            boot_id_path = shell_quote(&self.paths.boot_id_path),
            prev_bid = shell_quote(&self.preflight.boot_id),
            lock = shell_quote(&self.paths.lock_path),
            dirty = shell_quote(&self.paths.boot_dirty),
            confirmed = shell_quote(&self.paths.confirmed),
            new = shell_quote(&self.req.new_system),
            prev_prof = shell_quote(self.preflight.restore_profile()),
        )
    }

    async fn recover_after_boot_only_ssh_error(
        &self,
        err_msg: String,
    ) -> Result<ActivateOutcome, ActivateError> {
        self.events.emit_log(
            &self.req.host_name,
            LogStream::Stderr,
            format!("boot update SSH error ({err_msg}); probing target state"),
        );

        let probe_cmd = self.build_boot_only_state_probe_cmd();
        let started = Instant::now();
        let mut deadline = started + Duration::from_secs(COMMIT_RECOVERY_POLL_SECS);
        let max_deadline = started + Duration::from_secs(COMMIT_RECOVERY_MAX_SECS);
        let extend = Duration::from_secs(if cfg!(test) { 1 } else { 15 });
        let mut last_state = String::new();

        loop {
            if let Ok(out) = self
                .ssh
                .run(
                    &self.req.target,
                    &probe_cmd,
                    SshExecOpts {
                        mode: SshMode::Fresh,
                        timeout: Some(Duration::from_secs(15)),
                        stream_logs: false,
                        privileged: false,
                    },
                )
                .await
                && out.exit_code == 0
            {
                let state = out.stdout.trim();
                last_state = state.to_string();
                match state {
                    "STATE=COMMITTED" => {
                        return self.finish_boot_only_committed(SshMode::Fresh).await;
                    }
                    "STATE=IN_PROGRESS" => {
                        deadline = deadline.max((Instant::now() + extend).min(max_deadline));
                    }
                    "STATE=BOOT_DIRTY" => {
                        return Err(ActivateError::ActivationFailed {
                            host: self.req.host_name.clone(),
                            detail: format!(
                                "boot update SSH error ({err_msg}); bootloader restore did not complete cleanly"
                            ),
                        });
                    }
                    "STATE=RESTORED" => {
                        return Err(ActivateError::ActivationFailed {
                            host: self.req.host_name.clone(),
                            detail: format!(
                                "boot update SSH error ({err_msg}); host restored previous boot generation"
                            ),
                        });
                    }
                    _ => break,
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            sleep(RECOVERY_POLL_INTERVAL).await;
        }

        let suffix = if last_state.is_empty() {
            String::new()
        } else {
            format!(" (last state: {last_state})")
        };
        Err(ActivateError::ActivationFailed {
            host: self.req.host_name.clone(),
            detail: format!("boot update SSH error: {err_msg}{suffix}"),
        })
    }

    async fn activate_without_watchdog(&self) -> Result<ActivateOutcome, ActivateError> {
        let lock_json = self.lock_json();
        let acquire_cmd = format!(
            "export PATH={path}; exec 9>>{lock}; flock -n 9 || exit 42; printf '%s\\n' {lock_json} > {lock}",
            path = shell_quote(&self.path_env),
            lock = shell_quote(&self.paths.lock_path),
            lock_json = shell_quote(&lock_json),
        );
        let lock_out = self
            .ssh
            .run_privileged(
                &self.req.target,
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
            return Err(
                read_lock_held_error(self.ssh, self.req, &self.paths.lock_path, self.events).await,
            );
        }

        let res = self.run_no_rollback_body().await;
        // leave the lock file metadata intact while the activation unit is still running
        let cleanup_cmd = format!(
            "export PATH={path}; \
             state=$(systemctl show -p ActiveState --value {unit} 2>/dev/null || echo inactive); \
             if [ \"$state\" != 'active' ] && [ \"$state\" != 'activating' ]; then \
               systemctl reset-failed {unit} 2>/dev/null || true; \
               {safe_rm}; \
             fi",
            path = shell_quote(&self.path_env),
            unit = shell_quote(&self.paths.activate_unit),
            safe_rm = safe_rm_lock_unlocked(&self.paths.lock_path, &self.req.run_id),
        );
        let _ = self
            .ssh
            .run_privileged(
                &self.req.target,
                &cleanup_cmd,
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

    async fn run_no_rollback_body(&self) -> Result<ActivateOutcome, ActivateError> {
        self.events.emit(PlutoEvent::HostPhase {
            host: self.req.host_name.clone(),
            phase: HostPhase::Activating,
            detail: Some("activating without watchdog".to_string()),
        });

        // register the generation in the system profile before switch updates bootloader entries
        if self.req.action == ApplyAction::Switch {
            let set_cmd = format!(
                "export PATH={path}; nix-env -p {} --set {}",
                shell_quote(&self.paths.system_profile),
                shell_quote(&self.req.new_system),
                path = shell_quote(&self.path_env),
            );
            let out = self
                .ssh
                .run_privileged(
                    &self.req.target,
                    &set_cmd,
                    SshExecOpts {
                        mode: SshMode::Multiplexed,
                        timeout: Some(Duration::from_secs(PROFILE_SET_TIMEOUT_SECS)),
                        stream_logs: true,
                        privileged: true,
                    },
                )
                .await?;
            if out.exit_code != 0 {
                return Err(ActivateError::ActivationFailed {
                    host: self.req.host_name.clone(),
                    detail: format!("nix-env --set exited with {}", out.exit_code),
                });
            }
        }

        run_managed_activation(
            self.ssh,
            self.req,
            &self.paths,
            &self.path_env,
            None,
            self.req.action,
        )
        .await?;

        if let Err(reason) =
            verify_post_activation(self.ssh, self.req, &self.preflight.baseline, self.events).await
        {
            return Err(ActivateError::ActivationFailed {
                host: self.req.host_name.clone(),
                detail: reason,
            });
        }

        let reboot_required =
            check_reboot_required(self.ssh, &self.req.target, &self.req.new_system).await;
        self.events.emit(PlutoEvent::HostPhase {
            host: self.req.host_name.clone(),
            phase: HostPhase::Done,
            detail: done_detail(self.req.action, reboot_required),
        });
        Ok(ActivateOutcome {
            status: ActivateStatus::Committed,
            previous_system: self.preflight.current_system.clone(),
            reboot_required,
            detail: None,
        })
    }

    async fn activate_with_watchdog(&self) -> Result<ActivateOutcome, ActivateError> {
        let act_timeout = validate_rollback_window(&self.req.host_name, &self.req.rollback_cfg)?;

        self.events.emit(PlutoEvent::HostPhase {
            host: self.req.host_name.clone(),
            phase: HostPhase::Activating,
            detail: Some("arming rollback watchdog".to_string()),
        });
        self.arm_watchdog_and_lock().await?;

        self.events.emit(PlutoEvent::HostPhase {
            host: self.req.host_name.clone(),
            phase: HostPhase::Activating,
            detail: Some("switching configuration".to_string()),
        });

        if let Err(err) = run_managed_activation(
            self.ssh,
            self.req,
            &self.paths,
            &self.path_env,
            Some(act_timeout),
            ApplyAction::Test,
        )
        .await
        {
            let reason = match err {
                ActivateError::ActivationFailed { detail, .. } => detail,
                other => other.to_string(),
            };
            return self.handle_failure_and_rollback(reason, false).await;
        }

        if let Err(reason) =
            verify_post_activation(self.ssh, self.req, &self.preflight.baseline, self.events).await
        {
            return self.handle_failure_and_rollback(reason, false).await;
        }

        let finalizing_detail = if self.req.action == ApplyAction::Switch {
            "committing boot generation"
        } else {
            "confirming test activation"
        };
        self.events.emit(PlutoEvent::HostPhase {
            host: self.req.host_name.clone(),
            phase: HostPhase::Finalizing,
            detail: Some(finalizing_detail.to_string()),
        });

        self.commit_activation().await
    }

    async fn arm_watchdog_and_lock(&self) -> Result<(), ActivateError> {
        let lock_json = self.lock_json();
        let script = build_watchdog_script(&WatchdogScriptOpts {
            paths: &self.paths,
            prev_system: &self.preflight.current_system,
            restore_profile: self.preflight.restore_profile(),
            timeout_secs: self.req.rollback_cfg.confirm_timeout_secs,
            rollback_timeout_secs: self.rollback_timeout_secs(),
            lock_json: &lock_json,
            run_id: &self.req.run_id,
            path_env: &self.path_env,
        });
        let unit = self.paths.watchdog_unit_base();

        // create confirm_lock before starting watchdog so both sides lock one inode
        let start_cmd = format!(
            "export PATH={path}; \
             rm -f {markers}; \
             : > {confirm_lock}; \
             systemctl reset-failed {unit_svc} 2>/dev/null || true; \
             systemd-run --unit={unit} --service-type=exec /bin/sh -c {script}",
            path = shell_quote(&self.path_env),
            markers = self.paths.tx_markers_quoted(),
            confirm_lock = shell_quote(&self.paths.confirm_lock),
            unit_svc = shell_quote(&self.paths.watchdog_unit),
            unit = shell_quote(unit),
            script = shell_quote(&script),
        );

        let out = self
            .ssh
            .run_privileged(
                &self.req.target,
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
                host: self.req.host_name.clone(),
                detail: format!(
                    "systemd-run exited with {}: {}",
                    out.exit_code,
                    out.stderr.trim()
                ),
            });
        }

        self.poll_watchdog_armed().await
    }

    async fn poll_watchdog_armed(&self) -> Result<(), ActivateError> {
        let poll_cmd = format!(
            "export PATH={path}; \
             if [ -e {armed} ]; then echo 'ARMED'; \
             else \
               state=$(systemctl show -p ActiveState --value {unit_svc} 2>/dev/null || echo unknown); \
               status=$(systemctl show -p ExecMainStatus --value {unit_svc} 2>/dev/null || echo 1); \
               echo \"STATE=$state:$status\"; \
             fi",
            path = shell_quote(&self.path_env),
            armed = shell_quote(&self.paths.armed),
            unit_svc = shell_quote(&self.paths.watchdog_unit),
        );

        for _ in 0..25 {
            let poll = self
                .ssh
                .run_privileged(
                    &self.req.target,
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
                let _ = self
                    .ssh
                    .run_privileged(
                        &self.req.target,
                        &format!(
                            "export PATH={}; systemctl reset-failed {} 2>/dev/null || true",
                            shell_quote(&self.path_env),
                            shell_quote(&self.paths.watchdog_unit)
                        ),
                        SshExecOpts {
                            mode: SshMode::Multiplexed,
                            timeout: Some(Duration::from_secs(10)),
                            stream_logs: false,
                            privileged: true,
                        },
                    )
                    .await;
                if status == "42" {
                    return Err(
                        read_lock_held_error(self.ssh, self.req, &self.paths.lock_path, self.events)
                            .await,
                    );
                }
                return Err(ActivateError::WatchdogArmFailed {
                    host: self.req.host_name.clone(),
                    detail: format!("watchdog exited early ({state}, status {status})"),
                });
            }
            sleep(WATCHDOG_POLL_INTERVAL).await;
        }

        Err(ActivateError::WatchdogArmFailed {
            host: self.req.host_name.clone(),
            detail: "timed out waiting for watchdog arm marker".to_string(),
        })
    }

    async fn commit_activation(&self) -> Result<ActivateOutcome, ActivateError> {
        let is_switch = self.req.action == ApplyAction::Switch;
        let lock_wait_secs = 60;
        let commit_cmd = build_commit_script(&CommitScriptOpts {
            paths: &self.paths,
            new_system: &self.req.new_system,
            restore_profile: is_switch.then(|| self.preflight.restore_profile()),
            is_switch,
            lock_wait_secs,
            run_id: &self.req.run_id,
            path_env: &self.path_env,
        });
        let commit_ssh_timeout = if is_switch {
            Duration::from_secs(lock_wait_secs + BOOT_STEP_WORST_SECS * 2 + 30)
        } else {
            Duration::from_secs(lock_wait_secs + 30)
        };

        let out = match self
            .ssh
            .run_privileged(
                &self.req.target,
                &commit_cmd,
                SshExecOpts {
                    mode: SshMode::Multiplexed,
                    timeout: Some(commit_ssh_timeout),
                    stream_logs: true,
                    privileged: true,
                },
            )
            .await
        {
            Ok(out) => out,
            Err(err) => {
                return self
                    .recover_after_commit_ssh_error(err.to_string(), is_switch)
                    .await;
            }
        };

        if out
            .stdout
            .lines()
            .any(|l| l.trim() == ALREADY_ROLLED_BACK_OK_MARKER)
        {
            let reason = "watchdog rolled back before commit".to_string();
            let recovery = self
                .poll_recovery(Duration::from_secs(RECOVERY_POLL_SECS), false, false)
                .await;
            if recovery.is_recovered() {
                self.cleanup_remote_tx_files(SshMode::Fresh).await;
            }
            self.emit_recovery_check(&recovery);
            return self.finish_rollback(recovery.is_recovered(), None, reason);
        }

        if out
            .stdout
            .lines()
            .any(|l| l.trim() == ALREADY_ROLLED_BACK_FAILED_MARKER)
        {
            return self
                .handle_failure_and_rollback(
                    "watchdog rollback failed before commit".to_string(),
                    is_switch,
                )
                .await;
        }

        let has_commit_failed = parse_commit_failed_marker(&out.stderr).is_some();
        if out.exit_code == 255 && !has_commit_failed {
            let reason = extract_meaningful_failure_line(&out.stderr)
                .map(|l| format!("SSH exited with 255: {l}"))
                .unwrap_or_else(|| "SSH connection dropped (exit 255)".to_string());
            return self.recover_after_commit_ssh_error(reason, is_switch).await;
        }

        if out.exit_code != 0 {
            let detail = format_boot_commit_failure("commit", out.exit_code, &out.stderr);
            return self.handle_failure_and_rollback(detail, is_switch).await;
        }

        self.finish_committed(SshMode::Multiplexed).await
    }

    async fn recover_after_commit_ssh_error(
        &self,
        err_msg: String,
        is_switch: bool,
    ) -> Result<ActivateOutcome, ActivateError> {
        self.events.emit_log(
            &self.req.host_name,
            LogStream::Stderr,
            format!("commit SSH error ({err_msg}); probing target state"),
        );

        let probe_cmd = self.build_commit_state_probe_cmd(is_switch);
        let started = Instant::now();
        let mut deadline = started + Duration::from_secs(COMMIT_RECOVERY_POLL_SECS);
        let max_deadline = started + Duration::from_secs(COMMIT_RECOVERY_MAX_SECS);
        let extend = Duration::from_secs(if cfg!(test) { 1 } else { 15 });
        loop {
            if let Ok(out) = self
                .ssh
                .run(
                    &self.req.target,
                    &probe_cmd,
                    SshExecOpts {
                        mode: SshMode::Fresh,
                        timeout: Some(Duration::from_secs(15)),
                        stream_logs: false,
                        privileged: false,
                    },
                )
                .await
                && out.exit_code == 0
            {
                match out.stdout.trim() {
                    "STATE=COMMITTED" => return self.finish_committed(SshMode::Fresh).await,
                    "STATE=ROLLED_BACK" => {
                        let recovery = self
                            .poll_recovery(Duration::from_secs(RECOVERY_POLL_SECS), false, is_switch)
                            .await;
                        if recovery.is_recovered() {
                            self.cleanup_remote_tx_files(SshMode::Fresh).await;
                        }
                        self.emit_recovery_check(&recovery);
                        return self.finish_rollback(
                            recovery.is_recovered(),
                            None,
                            format!("commit SSH error ({err_msg}); host watchdog rolled back"),
                        );
                    }
                    "STATE=IN_PROGRESS" => {
                        deadline = deadline.max((Instant::now() + extend).min(max_deadline));
                    }
                    _ => break,
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            sleep(RECOVERY_POLL_INTERVAL).await;
        }

        self.handle_failure_and_rollback(format!("commit SSH error: {err_msg}"), is_switch)
            .await
    }

    fn build_commit_state_probe_cmd(&self, is_switch: bool) -> String {
        format!(
            "export PATH={path}; \
             cur=$(readlink -f {cur_link} 2>/dev/null || true); \
             prof=$(readlink -f {sys_prof} 2>/dev/null || true); \
             bid=$(cat {boot_id_path} 2>/dev/null || true); \
             rebooted=0; \
             if [ -n {prev_bid} ] && [ -n \"$bid\" ] && [ \"$bid\" != {prev_bid} ]; then rebooted=1; fi; \
             lock_held=0; \
             if [ -e {confirm_lock} ]; then \
               if ! (exec 8<{confirm_lock}; flock -n 8) 2>/dev/null; then lock_held=1; fi; \
             fi; \
             if [ \"$lock_held\" -eq 1 ]; then echo 'STATE=IN_PROGRESS'; \
             elif [ -e {confirmed} ] && [ ! -e {dirty} ]; then echo 'STATE=COMMITTED'; \
             elif [ -e {ok} ] && [ ! -e {dirty} ]; then echo 'STATE=ROLLED_BACK'; \
             elif [ \"$rebooted\" -eq 1 ] && [ ! -e {dirty} ] && [ ! -e {ok} ] && [ ! -e {failed} ] && [ ! -e {started} ] && \
                  [ \"$cur\" = {new} ] && ( [ {is_switch} -eq 0 ] || [ \"$prof\" = {new} ] ); then echo 'STATE=COMMITTED'; \
             elif [ -e {armed} ] && [ ! -e {failed} ] && [ ! -e {dirty} ]; then echo 'STATE=IN_PROGRESS'; \
             else echo 'STATE=FAILED'; fi",
            path = shell_quote(&self.path_env),
            cur_link = shell_quote(&self.paths.current_system_link),
            sys_prof = shell_quote(&self.paths.system_profile),
            boot_id_path = shell_quote(&self.paths.boot_id_path),
            prev_bid = shell_quote(&self.preflight.boot_id),
            confirm_lock = shell_quote(&self.paths.confirm_lock),
            confirmed = shell_quote(&self.paths.confirmed),
            ok = shell_quote(&self.paths.rolledback_ok),
            dirty = shell_quote(&self.paths.boot_dirty),
            armed = shell_quote(&self.paths.armed),
            failed = shell_quote(&self.paths.rolledback_failed),
            started = shell_quote(&self.paths.rollback_started),
            new = shell_quote(&self.req.new_system),
            is_switch = if is_switch { 1 } else { 0 },
        )
    }

    async fn finish_committed(&self, cleanup_mode: SshMode) -> Result<ActivateOutcome, ActivateError> {
        self.cleanup_remote_tx_files(cleanup_mode).await;
        let reboot_required =
            check_reboot_required(self.ssh, &self.req.target, &self.req.new_system).await;
        self.events.emit(PlutoEvent::HostPhase {
            host: self.req.host_name.clone(),
            phase: HostPhase::Done,
            detail: done_detail(self.req.action, reboot_required),
        });
        Ok(ActivateOutcome {
            status: ActivateStatus::Committed,
            previous_system: self.preflight.current_system.clone(),
            reboot_required,
            detail: None,
        })
    }

    async fn handle_failure_and_rollback(
        &self,
        mut reason: String,
        verify_profile: bool,
    ) -> Result<ActivateOutcome, ActivateError> {
        self.events.emit_log(
            &self.req.host_name,
            LogStream::Stderr,
            format!("rolling back: {reason}"),
        );

        let lock_json = self.lock_json();
        let rb_timeout_secs = self.rollback_timeout_secs();
        let restore_budget = if verify_profile {
            BOOT_STEP_WORST_SECS
        } else {
            0
        };
        let lock_wait_secs = rb_timeout_secs + restore_budget + 15;
        let rollback_cmd = build_controller_rollback_script(&ControllerRollbackOpts {
            paths: &self.paths,
            prev_system: &self.preflight.current_system,
            restore_profile: self.preflight.restore_profile(),
            rollback_timeout_secs: rb_timeout_secs,
            lock_wait_secs,
            lock_json: &lock_json,
            run_id: &self.req.run_id,
            path_env: &self.path_env,
        });
        let ssh_timeout = Duration::from_secs(
            lock_wait_secs + rb_timeout_secs + restore_budget + 30,
        );

        let rb_res = self
            .ssh
            .run_privileged(
                &self.req.target,
                &rollback_cmd,
                SshExecOpts {
                    mode: SshMode::Multiplexed,
                    timeout: Some(ssh_timeout),
                    stream_logs: true,
                    privileged: true,
                },
            )
            .await;

        let controller_note = match rb_res {
            Ok(out) => {
                let report =
                    parse_controller_rollback_output(out.exit_code, &out.stdout, &out.stderr);
                if report.script_reached {
                    if let Some(res) = self
                        .finalize_script_rollback(&report, &mut reason, verify_profile)
                        .await
                    {
                        return res;
                    }
                    // controller ran first and failed while watchdog is still armed
                    return self
                        .wait_for_watchdog_or_fresh_retry(
                            &rollback_cmd,
                            ssh_timeout,
                            reason,
                            verify_profile,
                            false,
                        )
                        .await;
                }
                extract_meaningful_failure_line(&out.stderr)
                    .map(|l| format!("controller rollback exited with {}: {l}", out.exit_code))
                    .unwrap_or_else(|| format!("controller rollback exited with {}", out.exit_code))
            }
            Err(err) => {
                let msg = format!("controller rollback SSH failed: {err}");
                self.events.emit_log(&self.req.host_name, LogStream::Stderr, &msg);
                msg
            }
        };

        reason = format!("{reason} ({controller_note})");
        self.wait_for_watchdog_or_fresh_retry(
            &rollback_cmd,
            ssh_timeout,
            reason,
            verify_profile,
            true,
        )
        .await
    }

    async fn finalize_script_rollback(
        &self,
        report: &ControllerRollbackReport,
        reason: &mut String,
        verify_profile: bool,
    ) -> Option<Result<ActivateOutcome, ActivateError>> {
        if report.already_committed {
            self.events.emit_log(
                &self.req.host_name,
                LogStream::Stderr,
                "host already committed; skipped rollback",
            );
            return Some(self.finish_committed(SshMode::Fresh).await);
        }
        *reason = enrich_rollback_reason(reason, report);
        if report.watchdog_succeeded {
            self.events.emit_log(
                &self.req.host_name,
                LogStream::Stderr,
                "host watchdog rollback succeeded, skipped duplicate activation",
            );
        }
        if report.exit_code == 0 {
            let recovery = self
                .poll_recovery(Duration::from_secs(RECOVERY_POLL_SECS), false, verify_profile)
                .await;
            if recovery.is_recovered() {
                self.cleanup_remote_tx_files(SshMode::Fresh).await;
            }
            self.emit_recovery_check(&recovery);
            return Some(self.finish_rollback(recovery.is_recovered(), None, reason.clone()));
        }

        let watchdog_already_tried =
            report.watchdog_failed_code.is_some() || report.watchdog_incomplete;
        if watchdog_already_tried || report.lock_taken {
            let (diagnostic, prev_active) = self
                .run_single_recovery_diagnostic(verify_profile, report.exit_code)
                .await;
            self.emit_recovery_check(&diagnostic);
            return Some(self.finish_rollback(
                false,
                prev_active.then_some(report.exit_code),
                reason.clone(),
            ));
        }

        None
    }

    async fn wait_for_watchdog_or_fresh_retry(
        &self,
        rollback_cmd: &str,
        ssh_timeout: Duration,
        mut reason: String,
        verify_profile: bool,
        allow_fresh_retry: bool,
    ) -> Result<ActivateOutcome, ActivateError> {
        let wait_budget = Duration::from_secs(
            self.req.rollback_cfg.confirm_timeout_secs + WATCHDOG_WAIT_SLACK_SECS,
        );
        let recovery = self.poll_recovery(wait_budget, true, verify_profile).await;

        if matches!(recovery.terminal, RecoveryTerminal::AlreadyCommitted) {
            self.events.emit_log(
                &self.req.host_name,
                LogStream::Stderr,
                "host already committed; skipped rollback",
            );
            return self.finish_committed(SshMode::Fresh).await;
        }

        if recovery.is_recovered() {
            self.cleanup_remote_tx_files(SshMode::Fresh).await;
            self.emit_recovery_check(&recovery);
            return self.finish_rollback(true, None, reason);
        }

        let retry_trigger = match &recovery.terminal {
            RecoveryTerminal::RollbackFailed { actor, code, log } => {
                Some((Some((actor.as_str(), code.as_str())), log.as_str()))
            }
            RecoveryTerminal::WatchdogDead { log } => Some((None, log.as_str())),
            RecoveryTerminal::BootDirty | RecoveryTerminal::ProfileMismatch => Some((None, "")),
            _ => None,
        };

        if let Some((failed_info, wd_log)) = retry_trigger {
            if allow_fresh_retry
                && let Some(res) = self
                    .attempt_fresh_controller_retry(
                        rollback_cmd,
                        ssh_timeout,
                        &mut reason,
                        verify_profile,
                    )
                    .await
            {
                return res;
            }
            match failed_info {
                Some((actor, code)) => {
                    self.emit_rollback_failure_logs(actor, code, wd_log);
                    let note = format_rollback_failure_note(actor, code, wd_log);
                    if !reason.contains(&note) {
                        reason = format!("{reason} ({note})");
                    }
                }
                None if !wd_log.is_empty() => {
                    self.emit_log_lines(wd_log);
                }
                None => {}
            }
        }

        self.emit_recovery_check(&recovery);
        let prev_active_rc = match &recovery.terminal {
            RecoveryTerminal::RollbackFailed { code, .. } => {
                let (_, active) = self
                    .run_single_recovery_diagnostic(verify_profile, code.parse().unwrap_or(1))
                    .await;
                if active {
                    code.parse().ok()
                } else {
                    None
                }
            }
            _ => None,
        };
        self.finish_rollback(false, prev_active_rc, reason)
    }

    async fn attempt_fresh_controller_retry(
        &self,
        rollback_cmd: &str,
        ssh_timeout: Duration,
        reason: &mut String,
        verify_profile: bool,
    ) -> Option<Result<ActivateOutcome, ActivateError>> {
        let retry_res = self
            .ssh
            .run_privileged(
                &self.req.target,
                rollback_cmd,
                SshExecOpts {
                    mode: SshMode::Fresh,
                    timeout: Some(ssh_timeout),
                    stream_logs: true,
                    privileged: true,
                },
            )
            .await;

        match retry_res {
            Ok(out) => {
                let report =
                    parse_controller_rollback_output(out.exit_code, &out.stdout, &out.stderr);
                if report.script_reached {
                    if let Some(res) = self
                        .finalize_script_rollback(&report, reason, verify_profile)
                        .await
                    {
                        return Some(res);
                    }
                    let (diagnostic, prev_active) = self
                        .run_single_recovery_diagnostic(verify_profile, report.exit_code)
                        .await;
                    self.emit_recovery_check(&diagnostic);
                    return Some(self.finish_rollback(
                        false,
                        prev_active.then_some(report.exit_code),
                        reason.clone(),
                    ));
                }
                let note = match extract_meaningful_failure_line(&out.stderr) {
                    Some(line) => format!("fresh retry exited with {}: {line}", out.exit_code),
                    None => format!("fresh retry exited with {}", out.exit_code),
                };
                *reason = format!("{reason} ({note})");
            }
            Err(err) => {
                let msg = format!("fresh controller retry SSH failed: {err}");
                self.events.emit_log(&self.req.host_name, LogStream::Stderr, &msg);
                *reason = format!("{reason} ({msg})");
            }
        }
        None
    }

    async fn poll_recovery(
        &self,
        budget: Duration,
        require_marker: bool,
        verify_profile: bool,
    ) -> RecoveryOutcome {
        let started = Instant::now();
        let mut deadline = started + budget;
        let restore_budget = if verify_profile {
            BOOT_STEP_WORST_SECS
        } else {
            0
        };
        let max_deadline =
            started + budget + Duration::from_secs(self.rollback_timeout_secs() + restore_budget);

        loop {
            let last_msg = match self.probe_recovery(require_marker, verify_profile).await {
                RecoveryProbe::Recovered => {
                    return RecoveryOutcome {
                        terminal: RecoveryTerminal::Recovered,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        message: "previous generation verified over fresh SSH".to_string(),
                    };
                }
                RecoveryProbe::AlreadyCommitted => {
                    return RecoveryOutcome {
                        terminal: RecoveryTerminal::AlreadyCommitted,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        message: "host already committed".to_string(),
                    };
                }
                RecoveryProbe::RollbackFailed {
                    actor,
                    code,
                    watchdog_active,
                    log,
                    ..
                } => {
                    let msg = format_rollback_failure_note(&actor, &code, &log);
                    if watchdog_active && actor == "controller" {
                        msg
                    } else {
                        return RecoveryOutcome {
                            terminal: RecoveryTerminal::RollbackFailed { actor, code, log },
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            message: msg,
                        };
                    }
                }
                RecoveryProbe::WatchdogDead { message, log } => {
                    return RecoveryOutcome {
                        terminal: RecoveryTerminal::WatchdogDead { log },
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        message,
                    };
                }
                RecoveryProbe::BootDirty => {
                    return RecoveryOutcome {
                        terminal: RecoveryTerminal::BootDirty,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        message: "bootloader restore did not complete cleanly".to_string(),
                    };
                }
                RecoveryProbe::ProfileMismatch(message) => {
                    return RecoveryOutcome {
                        terminal: RecoveryTerminal::ProfileMismatch,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        message,
                    };
                }
                RecoveryProbe::InProgress => {
                    deadline =
                        deadline.max((Instant::now() + Duration::from_secs(10)).min(max_deadline));
                    "rollback still in progress".to_string()
                }
                RecoveryProbe::WaitingWatchdog => "waiting for host watchdog rollback".to_string(),
                RecoveryProbe::Mismatch(msg) | RecoveryProbe::Unreachable(msg) => msg,
            };

            if Instant::now() >= deadline {
                return RecoveryOutcome {
                    terminal: RecoveryTerminal::TimedOut,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    message: last_msg,
                };
            }
            sleep(RECOVERY_POLL_INTERVAL).await;
        }
    }

    async fn run_single_recovery_diagnostic(
        &self,
        verify_profile: bool,
        rollback_rc: i32,
    ) -> (RecoveryOutcome, bool) {
        let started = Instant::now();
        let expected_prof = self.preflight.restore_profile();
        let (msg, prev_active) = match self.probe_recovery(false, verify_profile).await {
            RecoveryProbe::Recovered => (
                format!(
                    "previous generation active over fresh SSH, but rollback exited with {rollback_rc}"
                ),
                true,
            ),
            RecoveryProbe::AlreadyCommitted => ("host already committed".to_string(), false),
            RecoveryProbe::RollbackFailed {
                actor,
                code,
                current_system,
                profile_system,
                boot_dirty,
                log,
                ..
            } => {
                let active = !boot_dirty
                    && current_system == self.preflight.current_system
                    && (!verify_profile || profile_system == expected_prof);
                if active {
                    (
                        format!(
                            "previous generation active over fresh SSH, but rollback exited with {rollback_rc}"
                        ),
                        true,
                    )
                } else {
                    (format_rollback_failure_note(&actor, &code, &log), false)
                }
            }
            RecoveryProbe::BootDirty => (
                "bootloader restore did not complete cleanly".to_string(),
                false,
            ),
            RecoveryProbe::WatchdogDead { message, .. } => (message, false),
            RecoveryProbe::InProgress => ("rollback still in progress".to_string(), false),
            RecoveryProbe::WaitingWatchdog => {
                ("waiting for host watchdog rollback".to_string(), false)
            }
            RecoveryProbe::ProfileMismatch(m)
            | RecoveryProbe::Mismatch(m)
            | RecoveryProbe::Unreachable(m) => (m, false),
        };
        (
            RecoveryOutcome {
                terminal: RecoveryTerminal::TimedOut,
                elapsed_ms: started.elapsed().as_millis() as u64,
                message: msg,
            },
            prev_active,
        )
    }

    async fn probe_recovery(&self, require_marker: bool, verify_profile: bool) -> RecoveryProbe {
        let cmd = build_recovery_probe_cmd(&RecoveryProbeOpts {
            paths: &self.paths,
            expected_system: &self.preflight.current_system,
            expected_profile: verify_profile.then(|| self.preflight.restore_profile()),
            prev_boot_id: &self.preflight.boot_id,
            require_marker,
            path_env: &self.path_env,
        });
        match self
            .ssh
            .run(
                &self.req.target,
                &cmd,
                SshExecOpts {
                    mode: SshMode::Fresh,
                    timeout: Some(Duration::from_secs(15)),
                    stream_logs: false,
                    privileged: false,
                },
            )
            .await
        {
            Ok(out) => parse_recovery_probe_output(
                out.exit_code,
                &out.stdout,
                &out.stderr,
                &self.preflight.current_system,
            ),
            Err(err) => RecoveryProbe::Unreachable(format!("fresh SSH failed: {err}")),
        }
    }

    async fn cleanup_remote_tx_files(&self, mode: SshMode) {
        let cmd = format!(
            "export PATH={path}; \
             systemctl stop {watchdog} 2>/dev/null || true; \
             if ! systemctl is-active --quiet {watchdog} 2>/dev/null; then \
               systemctl reset-failed {watchdog} {activate} 2>/dev/null || true; \
               rm -f {cleanup}; \
               {safe_rm_lock}; \
             fi",
            path = shell_quote(&self.path_env),
            watchdog = shell_quote(&self.paths.watchdog_unit),
            activate = shell_quote(&self.paths.activate_unit),
            cleanup = self.paths.cleanup_without_lock_quoted(),
            safe_rm_lock = safe_rm_lock_unlocked(&self.paths.lock_path, &self.req.run_id),
        );
        let _ = self
            .ssh
            .run_privileged(
                &self.req.target,
                &cmd,
                SshExecOpts {
                    mode,
                    timeout: Some(Duration::from_secs(10)),
                    stream_logs: false,
                    privileged: true,
                },
            )
            .await;
    }

    fn emit_rollback_failure_logs(&self, actor: &str, code: &str, log: &str) {
        self.events.emit_log(
            &self.req.host_name,
            LogStream::Stderr,
            format!("{actor} rollback failed with exit {code}"),
        );
        self.emit_log_lines(log);
    }

    fn emit_log_lines(&self, log: &str) {
        for line in log.lines() {
            if !line.trim().is_empty() {
                self.events
                    .emit_log(&self.req.host_name, LogStream::Stderr, line);
            }
        }
    }

    fn emit_recovery_check(&self, recovery: &RecoveryOutcome) {
        self.events.emit(PlutoEvent::HostCheckResult {
            host: self.req.host_name.clone(),
            name: "recovery-ssh".to_string(),
            passed: recovery.is_recovered(),
            elapsed_ms: recovery.elapsed_ms,
            message: recovery.message.clone(),
        });
    }

    fn finish_rollback(
        &self,
        recovered: bool,
        prev_active_with_failed_rc: Option<i32>,
        reason: String,
    ) -> Result<ActivateOutcome, ActivateError> {
        if recovered {
            self.events.emit(PlutoEvent::HostPhase {
                host: self.req.host_name.clone(),
                phase: HostPhase::RolledBack,
                detail: Some(reason.clone()),
            });
            Ok(ActivateOutcome {
                status: ActivateStatus::RolledBack,
                previous_system: self.preflight.current_system.clone(),
                reboot_required: false,
                detail: Some(reason),
            })
        } else {
            let detail = match prev_active_with_failed_rc {
                Some(rc) => format!(
                    "{reason}; previous generation {} is active, but rollback exited with {rc}",
                    self.preflight.current_system
                ),
                None => format!(
                    "{reason}; host did not recover to {}",
                    self.preflight.current_system
                ),
            };
            self.events.emit(PlutoEvent::HostPhase {
                host: self.req.host_name.clone(),
                phase: HostPhase::Failed,
                detail: Some(detail.clone()),
            });
            Err(ActivateError::RollbackFailed {
                host: self.req.host_name.clone(),
                detail,
            })
        }
    }
}

async fn read_lock_held_error(
    ssh: &SshClient,
    req: &ActivateRequest,
    lock_path: &str,
    events: &EventSender,
) -> ActivateError {
    let out = ssh
        .run(
            &req.target,
            &format!("cat {} 2>/dev/null || true", shell_quote(lock_path)),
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

fn done_detail(action: ApplyAction, reboot_required: bool) -> Option<String> {
    match (action, reboot_required) {
        (ApplyAction::Switch, true) => Some("reboot required".to_string()),
        (ApplyAction::Switch, false) => None,
        (ApplyAction::Test, true) => Some("test active, reboot required".to_string()),
        (ApplyAction::Test, false) => Some("test active".to_string()),
        (ApplyAction::Boot, true) => Some("boot updated, reboot required".to_string()),
        (ApplyAction::Boot, false) => Some("boot updated".to_string()),
        (ApplyAction::DryRun, _) => Some("dry-run".to_string()),
    }
}

fn collect_dry_activate_lines(stdout: &str, stderr: &str) -> String {
    stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim_end)
        .filter(|l| {
            let trimmed = l.trim();
            !trimmed.is_empty() && trimmed != "would activate the configuration..."
        })
        .collect::<Vec<_>>()
        .join("\n")
}

async fn run_managed_activation(
    ssh: &SshClient,
    req: &ActivateRequest,
    paths: &TxPaths,
    path_env: &str,
    timeout_secs: Option<u64>,
    action: ApplyAction,
) -> Result<(), ActivateError> {
    let verb = match action {
        ApplyAction::Switch => "switch",
        ApplyAction::Test => "test",
        ApplyAction::Boot => "boot",
        ApplyAction::DryRun => "dry-activate",
    };

    let cmd = build_managed_activation_cmd_with_path(
        paths,
        &req.new_system,
        timeout_secs,
        verb,
        path_env,
    );
    let ssh_timeout = match timeout_secs {
        Some(s) => Some(Duration::from_secs(s + 15)),
        None => Some(Duration::from_secs(NO_ROLLBACK_SSH_TIMEOUT_SECS)),
    };
    let out = ssh
        .run_privileged(
            &req.target,
            &cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: ssh_timeout,
                stream_logs: true,
                privileged: true,
            },
        )
        .await
        .map_err(|err| match err {
            crate::error::SshError::Timeout { secs, .. } if timeout_secs.is_none() => {
                ActivateError::ActivationFailed {
                    host: req.host_name.clone(),
                    detail: format!(
                        "SSH wait timed out after {secs}s; {} may still be running",
                        paths.activate_unit
                    ),
                }
            }
            other => ActivateError::from(other),
        })?;

    check_activation_output(&req.host_name, verb, out.exit_code, &out.stderr)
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
        return Err(format!("check 'fresh-ssh' failed: {fresh_msg}"));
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
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use chrono::Utc;
    use tempfile::TempDir;

    use super::*;
    use crate::events::{AppState, DeployMode, EventBus, EventEnvelope, RunRecorder};
    use crate::ops::replay::load_run_log;
    use crate::ui::headless::format_apply_summary;

    struct ShellHarness {
        dir: TempDir,
        root: PathBuf,
        run_dir: PathBuf,
        prev_sys: PathBuf,
        new_sys: PathBuf,
        invocations_file: PathBuf,
        systemctl_log: PathBuf,
        watchdog_active_flag: PathBuf,
        activate_active_flag: PathBuf,
        watchdog_wake_file: PathBuf,
        watchdog_pid_file: PathBuf,
        watchdog_sleep_pid_file: PathBuf,
        activate_override: PathBuf,
        path_env: String,
    }

    impl Drop for ShellHarness {
        fn drop(&mut self) {
            for pid_file in [&self.watchdog_sleep_pid_file, &self.watchdog_pid_file] {
                if let Ok(raw) = fs::read_to_string(pid_file) {
                    let pid = raw.trim();
                    if !pid.is_empty() {
                        let _ = Command::new("/bin/sh")
                            .arg("-c")
                            .arg(format!("kill -9 {pid} 2>/dev/null || true"))
                            .status();
                    }
                }
            }
        }
    }

    impl ShellHarness {
        fn new(prev_switch_body: &str, new_switch_body: &str) -> Self {
            let dir = TempDir::new().unwrap();
            let root = fs::canonicalize(dir.path()).unwrap();
            let run_dir = root.join("run");
            let prev_sys = root.join("prev-system");
            let new_sys = root.join("new-system");
            let bin_dir = root.join("bin");
            fs::create_dir_all(&run_dir).unwrap();
            fs::create_dir_all(prev_sys.join("bin")).unwrap();
            fs::create_dir_all(new_sys.join("bin")).unwrap();
            fs::create_dir_all(&bin_dir).unwrap();

            let invocations_file = root.join("invocations.log");
            let systemctl_log = root.join("systemctl.log");
            let watchdog_active_flag = root.join("watchdog.active");
            let activate_active_flag = root.join("activate.active");
            let watchdog_wake_file = root.join("watchdog.wake");
            let watchdog_pid_file = root.join("watchdog.pid");
            let watchdog_sleep_pid_file = root.join("watchdog-sleep.pid");
            let watchdog_sleep_done_file = root.join("watchdog-sleep.done");
            let watchdog_status_file = root.join("watchdog.status");
            let watchdog_script_file = root.join("watchdog.sh");
            let activate_override = root.join("activate-override.sh");
            let real_sleep = find_real_binary("sleep");

            write_executable(
                &bin_dir.join("sleep"),
                &format!(
                    concat!(
                        "#!/bin/sh\n",
                        "if [ \"${{PLUTO_WD_SLEEP:-0}}\" = '1' ] && [ ! -e {sleep_done} ]; then\n",
                        "  echo $$ > {sleep_pid}\n",
                        "  while [ ! -e {wake} ]; do\n",
                        "    {real_sleep} 0.02\n",
                        "  done\n",
                        "  : > {sleep_done}\n",
                        "  rm -f {sleep_pid}\n",
                        "  exit 0\n",
                        "fi\n",
                        "exec {real_sleep} \"$@\"\n",
                    ),
                    sleep_done = shell_quote(watchdog_sleep_done_file.to_str().unwrap()),
                    sleep_pid = shell_quote(watchdog_sleep_pid_file.to_str().unwrap()),
                    wake = shell_quote(watchdog_wake_file.to_str().unwrap()),
                    real_sleep = shell_quote(&real_sleep),
                ),
            );
            write_executable(
                &bin_dir.join("systemctl"),
                &format!(
                    concat!(
                        "#!/bin/sh\n",
                        "printf '%s\\n' \"$*\" >> {log}\n",
                        "cmd=\"$1\"\n",
                        "last=\"\"\n",
                        "for a in \"$@\"; do last=\"$a\"; done\n",
                        "case \"$cmd\" in\n",
                        "  is-active)\n",
                        "    case \"$last\" in\n",
                        "      *activate*) [ -e {act_flag} ] && exit 0 || exit 3 ;;\n",
                        "      *) [ -e {flag} ] && exit 0 || exit 3 ;;\n",
                        "    esac\n",
                        "    ;;\n",
                        "  show)\n",
                        "    case \"$*\" in\n",
                        "      *ExecMainStatus*)\n",
                        "        [ -f {wd_status} ] && cat {wd_status} || echo 0\n",
                        "        exit 0\n",
                        "        ;;\n",
                        "    esac\n",
                        "    case \"$last\" in\n",
                        "      *activate*) [ -e {act_flag} ] && echo active || echo inactive ;;\n",
                        "      *)\n",
                        "        if [ -e {flag} ]; then\n",
                        "          echo active\n",
                        "        elif [ -f {wd_status} ] && [ \"$(cat {wd_status})\" != '0' ]; then\n",
                        "          echo failed\n",
                        "        else\n",
                        "          echo inactive\n",
                        "        fi\n",
                        "        ;;\n",
                        "    esac\n",
                        "    exit 0\n",
                        "    ;;\n",
                        "  stop)\n",
                        "    case \"$2\" in\n",
                        "      *watchdog*)\n",
                        "        if [ -f {sleep_pid} ]; then kill -9 \"$(cat {sleep_pid})\" 2>/dev/null || true; fi\n",
                        "        if [ -f {wd_pid} ]; then\n",
                        "          pid=\"$(cat {wd_pid})\"\n",
                        "          kill \"$pid\" 2>/dev/null || true\n",
                        "          i=0\n",
                        "          while kill -0 \"$pid\" 2>/dev/null && [ \"$i\" -lt 50 ]; do\n",
                        "            {real_sleep} 0.02\n",
                        "            i=$((i + 1))\n",
                        "          done\n",
                        "          kill -9 \"$pid\" 2>/dev/null || true\n",
                        "        fi\n",
                        "        rm -f {flag} {wd_pid} {sleep_pid}\n",
                        "        ;;\n",
                        "      *activate*) rm -f {act_flag} ;;\n",
                        "    esac\n",
                        "    exit 0\n",
                        "    ;;\n",
                        "esac\n",
                        "exit 0\n",
                    ),
                    log = shell_quote(systemctl_log.to_str().unwrap()),
                    flag = shell_quote(watchdog_active_flag.to_str().unwrap()),
                    act_flag = shell_quote(activate_active_flag.to_str().unwrap()),
                    wd_status = shell_quote(watchdog_status_file.to_str().unwrap()),
                    wd_pid = shell_quote(watchdog_pid_file.to_str().unwrap()),
                    sleep_pid = shell_quote(watchdog_sleep_pid_file.to_str().unwrap()),
                    real_sleep = shell_quote(&real_sleep),
                ),
            );
            write_executable(
                &bin_dir.join("nix-env"),
                concat!(
                    "#!/bin/sh\n",
                    "prof=''\n",
                    "target=''\n",
                    "while [ $# -gt 0 ]; do\n",
                    "  case \"$1\" in\n",
                    "    -p) prof=\"$2\"; shift 2 ;;\n",
                    "    --set) target=\"$2\"; shift 2 ;;\n",
                    "    *) shift ;;\n",
                    "  esac\n",
                    "done\n",
                    "ln -sfn \"$target\" \"$prof\"\n",
                ),
            );
            write_executable(
                &bin_dir.join("systemd-run"),
                &format!(
                    concat!(
                        "#!/bin/sh\n",
                        "UNIT=''\n",
                        "WAIT=0\n",
                        "while [ $# -gt 0 ]; do\n",
                        "  case \"$1\" in\n",
                        "    --wait) WAIT=1; shift ;;\n",
                        "    --unit=*) UNIT=\"${{1#--unit=}}\"; shift ;;\n",
                        "    --*) shift ;;\n",
                        "    *) break ;;\n",
                        "  esac\n",
                        "done\n",
                        "if [ \"$WAIT\" -eq 0 ]; then\n",
                        "  printf '%s' \"$3\" > {wd_script}\n",
                        "  rm -f {wd_status}\n",
                        "  : > {flag}\n",
                        "  (\n",
                        "    PLUTO_WD_SLEEP=1 /bin/sh -c \"$3\" >/dev/null 2>&1\n",
                        "    echo $? > {wd_status}\n",
                        "    rm -f {flag}\n",
                        "  ) </dev/null >/dev/null 2>&1 &\n",
                        "  echo $! > {wd_pid}\n",
                        "  exit 0\n",
                        "fi\n",
                        "if [ -f {act_override} ]; then\n",
                        "  /bin/sh {act_override} \"$@\"\n",
                        "  exit $?\n",
                        "fi\n",
                        "\"$@\"\n",
                        "rc=$?\n",
                        "if [ \"$rc\" -eq 0 ]; then\n",
                        "  echo '          Finished with result: success' >&2\n",
                        "  echo 'Main processes terminated with: code=exited, status=0/SUCCESS' >&2\n",
                        "else\n",
                        "  echo '          Finished with result: exit-code' >&2\n",
                        "  echo \"Main processes terminated with: code=exited, status=$rc/FAILURE\" >&2\n",
                        "fi\n",
                        "exit \"$rc\"\n",
                    ),
                    flag = shell_quote(watchdog_active_flag.to_str().unwrap()),
                    wd_script = shell_quote(watchdog_script_file.to_str().unwrap()),
                    wd_status = shell_quote(watchdog_status_file.to_str().unwrap()),
                    wd_pid = shell_quote(watchdog_pid_file.to_str().unwrap()),
                    act_override = shell_quote(activate_override.to_str().unwrap()),
                ),
            );
            ensure_flock_in(&bin_dir);

            write_executable(
                &prev_sys.join("bin/switch-to-configuration"),
                &format!(
                    "#!/bin/sh\nINV_FILE={}\nCUR_LINK={}\nPREV_SYS={}\n{prev_switch_body}\n",
                    shell_quote(invocations_file.to_str().unwrap()),
                    shell_quote(run_dir.join("current-system").to_str().unwrap()),
                    shell_quote(prev_sys.to_str().unwrap()),
                ),
            );
            write_executable(
                &new_sys.join("bin/switch-to-configuration"),
                &format!(
                    "#!/bin/sh\nINV_FILE={}\nCUR_LINK={}\nNEW_SYS={}\n{new_switch_body}\n",
                    shell_quote(invocations_file.to_str().unwrap()),
                    shell_quote(run_dir.join("current-system").to_str().unwrap()),
                    shell_quote(new_sys.to_str().unwrap()),
                ),
            );

            symlink(&prev_sys, run_dir.join("current-system")).unwrap();
            symlink(&prev_sys, run_dir.join("system-profile")).unwrap();
            fs::write(run_dir.join("boot-id"), "boot-1\n").unwrap();

            let base_path =
                std::env::var("PATH").unwrap_or_else(|_| "/bin:/usr/bin".to_string());
            let path_env = format!("{}:{base_path}", bin_dir.display());
            Self {
                dir,
                root,
                run_dir,
                prev_sys,
                new_sys,
                invocations_file,
                systemctl_log,
                watchdog_active_flag,
                activate_active_flag,
                watchdog_wake_file,
                watchdog_pid_file,
                watchdog_sleep_pid_file,
                activate_override,
                path_env,
            }
        }

        fn set_activate_override(&self, body: &str) {
            fs::write(&self.activate_override, format!("#!/bin/sh\n{body}\n")).unwrap();
        }

        fn paths(&self, tx_id: &str) -> TxPaths {
            TxPaths::in_dir(self.run_dir.to_str().unwrap(), tx_id)
        }

        fn env(&self, tx_id: &str) -> ActivateEnv {
            ActivateEnv {
                paths_override: Some(self.paths(tx_id)),
                path_env: self.path_env.clone(),
            }
        }

        fn invocation_count(&self) -> usize {
            fs::read_to_string(&self.invocations_file)
                .map(|s| s.lines().count())
                .unwrap_or(0)
        }

        fn write_fake_ssh(&self, pre_dispatch: &str) -> PathBuf {
            let script = self.root.join("fake-ssh.sh");
            fs::write(
                &script,
                format!(
                    concat!(
                        "#!/bin/sh\n",
                        "export PATH={path}\n",
                        "FRESH=0\n",
                        "for arg in \"$@\"; do\n",
                        "  if [ \"$arg\" = 'ControlPath=none' ]; then FRESH=1; fi\n",
                        "done\n",
                        "while [ $# -gt 0 ]; do\n",
                        "  if [ \"$1\" = '--' ]; then shift; break; fi\n",
                        "  shift\n",
                        "done\n",
                        "DEST=\"$1\"\n",
                        "CMD=\"$2\"\n",
                        "case \"$CMD\" in\n",
                        "  'id -u') echo 0; exit 0 ;;\n",
                        "esac\n",
                        "{pre_dispatch}\n",
                        "/bin/sh -c \"$CMD\"\n",
                    ),
                    path = shell_quote(&self.path_env),
                    pre_dispatch = pre_dispatch,
                ),
            )
            .unwrap();
            script
        }
    }

    fn find_real_binary(name: &str) -> String {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return candidate.to_string_lossy().to_string();
                }
            }
        }
        format!("/bin/{name}")
    }

    fn write_executable(path: &Path, content: &str) {
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, content).unwrap();
        let mut perms = fs::metadata(&tmp).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&tmp, perms).unwrap();
        fs::rename(&tmp, path).unwrap();
    }

    fn ensure_flock_in(bin_dir: &Path) {
        if Command::new("flock")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return;
        }
        write_executable(
            &bin_dir.join("flock"),
            concat!(
                "#!/usr/bin/perl\n",
                "use strict;\n",
                "use Fcntl qw(:flock);\n",
                "use Time::HiRes qw(sleep time);\n",
                "my ($nb, $wait) = (0, undef);\n",
                "while (@ARGV && $ARGV[0] =~ /^-/) {\n",
                "    my $opt = shift @ARGV;\n",
                "    if ($opt eq '-n') { $nb = 1; }\n",
                "    elsif ($opt eq '-w') { $wait = shift @ARGV; }\n",
                "}\n",
                "my $fd = shift @ARGV;\n",
                "exit 2 unless defined $fd && $fd =~ /^\\d+$/;\n",
                "my $fh;\n",
                "open($fh, '+<&=', $fd) || open($fh, '<&=', $fd) || exit 1;\n",
                "if ($nb) { exit(flock($fh, LOCK_EX | LOCK_NB) ? 0 : 1); }\n",
                "if (defined $wait) {\n",
                "    my $end = time() + $wait;\n",
                "    while (!flock($fh, LOCK_EX | LOCK_NB)) {\n",
                "        exit 1 if time() >= $end;\n",
                "        sleep 0.02;\n",
                "    }\n",
                "    exit 0;\n",
                "}\n",
                "exit(flock($fh, LOCK_EX) ? 0 : 1);\n",
            ),
        );
    }

    fn sample_request(
        host: &str,
        new_sys: &Path,
        action: ApplyAction,
        no_rollback: bool,
    ) -> ActivateRequest {
        ActivateRequest {
            host_name: host.to_string(),
            target: SshTarget {
                name: host.to_string(),
                host: "127.0.0.1".to_string(),
                user: Some("root".to_string()),
                port: None,
                proxy_jump: None,
                ssh_opts: Vec::new(),
            },
            new_system: new_sys.to_string_lossy().to_string(),
            action,
            rollback_cfg: MagicRollbackConfig {
                enable: true,
                confirm_timeout_secs: 60,
                soak_secs: 0,
            },
            no_rollback,
            watch_units: Vec::new(),
            checks: BTreeMap::new(),
            lock_info: LockInfo {
                engineer: "ops".to_string(),
                git_rev: "deadbeef".to_string(),
                run_id: "run-e2e".to_string(),
                started_at: Utc::now(),
            },
            run_id: "run-e2e".to_string(),
        }
    }

    async fn drain_events(rx: &mut crate::events::EventReceiver) -> Vec<EventEnvelope> {
        let mut out = Vec::new();
        while let Some(env) = rx.recv().await {
            out.push(env);
        }
        out
    }

    #[test]
    fn sanitizes_transaction_ids_and_computes_timeouts() {
        assert_eq!(sanitize_tx_id("20261201T19Z/nuc_01"), "20261201T19Z-nuc-01");
        assert_eq!(sanitize_tx_id(""), "tx");
        assert_eq!(compute_activate_timeout(60, 10), Some(40));
        assert_eq!(compute_activate_timeout(60, 0), Some(50));
        assert_eq!(compute_activate_timeout(20, 0), Some(10));
        assert_eq!(compute_activate_timeout(15, 0), Some(5));
        assert_eq!(compute_activate_timeout(12, 0), None);
        assert_eq!(compute_activate_timeout(15, 10), None);
        for (confirm, soak) in [(60, 10), (120, 30), (25, 5), (15, 0)] {
            let act = compute_activate_timeout(confirm, soak).unwrap();
            assert!(act + ACTIVATION_STOP_TIMEOUT_SECS + soak + MIN_CHECK_BUDGET_SECS <= confirm);
        }
    }

    #[test]
    fn parses_preflight_output_and_baseline() {
        let stdout = concat!(
            "CURRENT_SYSTEM=/nix/store/curr-sys\n",
            "PROFILE_SYSTEM=/nix/store/prof-sys\n",
            "BOOT_ID=abc-123\n",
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
        assert_eq!(info.boot_id, "abc-123");
        assert_eq!(info.boot_avail_kib, 524_288);
        assert!(info.baseline.failed_units.contains("old.service"));
        assert_eq!(info.baseline.watch_restarts.get("api.service"), Some(&1));
    }

    #[test]
    fn check_activation_output_handles_old_and_new_footers_signals_and_priority() {
        let paths = TxPaths::new("run-1-nuc-01");
        let cmd = build_managed_activation_cmd(&paths, "/nix/store/new-sys", Some(40), "test");
        assert!(cmd.contains("--service-type=oneshot"));
        assert!(cmd.contains("--property=TimeoutStartSec=40"));
        assert!(cmd.contains("--property=TimeoutStopSec=3"));
        assert!(cmd.contains("LC_ALL=C systemd-run"));

        let no_rb_cmd = build_managed_activation_cmd(&paths, "/nix/store/new-sys", None, "switch");
        assert!(no_rb_cmd.contains("--property=TimeoutStartSec=infinity"));
        assert!(!no_rb_cmd.contains("TimeoutStopSec"));

        let incident_stderr = concat!(
            "Running as unit: pluto-activate-run-1-nuc-01.service\n",
            "reloading the following user units: dbus.service\n",
            "          Finished with result: success\n",
            "Main processes terminated with: code=killed, status=15/TERM\n",
            "               Service runtime: 59.856s\n",
        );
        let err = check_activation_output("nuc-01", "test", 0, incident_stderr).unwrap_err();
        assert!(err.to_string().contains("interrupted"));
        assert!(err.to_string().contains("code=killed, status=15/TERM"));

        let old_killed = concat!(
            "          Finished with result: success\n",
            "Main processes terminated with: code=killed/status=15\n",
        );
        assert!(check_activation_output("nuc-01", "test", 0, old_killed).is_err());

        let old_ok = concat!(
            "          Finished with result: success\n",
            "Main processes terminated with: code=exited/status=0\n",
        );
        assert!(check_activation_output("nuc-01", "test", 0, old_ok).is_ok());

        let new_ok = concat!(
            "          Finished with result: success\n",
            "Main processes terminated with: code=exited, status=0/SUCCESS\n",
        );
        assert!(check_activation_output("nuc-01", "test", 0, new_ok).is_ok());

        let wd_sigterm = concat!(
            "          Finished with result: signal\n",
            "Main processes terminated with: code=killed, status=15/TERM\n",
            "PLUTO_WATCHDOG_INTERRUPTED\n",
        );
        let wd_err = check_activation_output("nuc-01", "test", 255, wd_sigterm).unwrap_err();
        assert!(wd_err.to_string().contains("rollback watchdog"));
        assert!(wd_err.to_string().contains("code=killed, status=15/TERM"));

        let priority_log = concat!(
            "warning: the following units failed: dbus.service\n",
            "Connection info: trailing status noise\n",
        );
        assert_eq!(
            extract_meaningful_failure_line(priority_log),
            Some("warning: the following units failed: dbus.service")
        );

        let ssh_drop = check_activation_output("nuc-01", "test", 255, "Connection reset by peer\n")
            .unwrap_err();
        assert!(ssh_drop.to_string().contains("SSH connection lost"));

        let sudo_err = check_activation_output(
            "nuc-01",
            "test",
            1,
            "sudo: PAM account management error: Module is unknown\nhint: configure passwordless sudo\n",
        )
        .unwrap_err();
        assert!(sudo_err.to_string().contains("PAM account management error"));
        assert!(!sudo_err.to_string().contains("hint:"));
    }

    #[test]
    fn watchdog_failed_rollback_retains_error_and_allows_one_controller_retry() {
        let harness = ShellHarness::new(
            r#"
count=0
if [ -f "$INV_FILE" ]; then
  count=$(wc -l < "$INV_FILE" | tr -d ' ')
fi
count=$((count + 1))
printf '%s %s\n' "$count" "$*" >> "$INV_FILE"
echo "Checking switch inhibitors... done"
echo "activating the configuration..."
if [ "$count" -eq 1 ]; then
  echo "warning: the following units failed: dbus.service" >&2
  echo "error: trailing detail" >&2
  exit 17
fi
ln -sfn "$PREV_SYS" "$CUR_LINK"
echo "controller retry restored system"
exit 0
"#,
            "exit 0",
        );
        let paths = harness.paths("tx-fail-then-ok");
        fs::write(&paths.confirm_lock, "").unwrap();

        let wd_script = build_watchdog_script(&WatchdogScriptOpts {
            paths: &paths,
            prev_system: harness.prev_sys.to_str().unwrap(),
            restore_profile: harness.prev_sys.to_str().unwrap(),
            timeout_secs: 0,
            rollback_timeout_secs: 30,
            lock_json: r#"{"run_id":"r1"}"#,
            run_id: "r1",
            path_env: &harness.path_env,
        });
        let wd_out = Command::new("/bin/sh")
            .arg("-c")
            .arg(&wd_script)
            .output()
            .unwrap();

        assert_eq!(wd_out.status.code(), Some(17));
        assert!(!Path::new(&paths.rolledback_ok).exists());
        assert_eq!(
            fs::read_to_string(&paths.rolledback_failed).unwrap().trim(),
            "watchdog:17"
        );

        let probe_cmd = build_recovery_probe_cmd(&RecoveryProbeOpts {
            paths: &paths,
            expected_system: harness.prev_sys.to_str().unwrap(),
            expected_profile: None,
            prev_boot_id: "boot-1",
            require_marker: true,
            path_env: &harness.path_env,
        });
        let probe_exec = Command::new("/bin/sh")
            .arg("-c")
            .arg(&probe_cmd)
            .output()
            .unwrap();
        let probe_res = parse_recovery_probe_output(
            probe_exec.status.code().unwrap_or(1),
            &String::from_utf8_lossy(&probe_exec.stdout),
            &String::from_utf8_lossy(&probe_exec.stderr),
            harness.prev_sys.to_str().unwrap(),
        );
        assert!(matches!(
            probe_res,
            RecoveryProbe::RollbackFailed {
                ref actor,
                ref code,
                watchdog_active: false,
                ref log,
                ..
            } if actor == "watchdog" && code == "17" && log.contains("the following units failed: dbus.service")
        ));

        let ctrl_script = build_controller_rollback_script(&ControllerRollbackOpts {
            paths: &paths,
            prev_system: harness.prev_sys.to_str().unwrap(),
            restore_profile: harness.prev_sys.to_str().unwrap(),
            rollback_timeout_secs: 30,
            lock_wait_secs: 5,
            lock_json: r#"{"run_id":"r1"}"#,
            run_id: "r1",
            path_env: &harness.path_env,
        });
        let ctrl_out = Command::new("/bin/sh")
            .arg("-c")
            .arg(&ctrl_script)
            .output()
            .unwrap();

        assert_eq!(ctrl_out.status.code(), Some(0));
        let report = parse_controller_rollback_output(
            0,
            &String::from_utf8_lossy(&ctrl_out.stdout),
            &String::from_utf8_lossy(&ctrl_out.stderr),
        );
        assert!(report.script_reached);
        assert!(!report.watchdog_succeeded);
        assert_eq!(report.watchdog_failed_code.as_deref(), Some("17"));

        let summary_reason = enrich_rollback_reason(
            "switch-to-configuration test interrupted (code=killed, status=15/TERM)",
            &report,
        );
        assert!(summary_reason.contains("the following units failed: dbus.service"));
        assert!(!summary_reason.contains("Checking switch inhibitors"));
        assert!(summary_reason.contains("controller retry succeeded"));
        assert_eq!(harness.invocation_count(), 2);
        assert!(Path::new(&paths.rolledback_ok).exists());
        assert!(fs::read_to_string(&harness.systemctl_log).unwrap().contains("reset-failed"));
    }

    #[test]
    fn watchdog_successful_rollback_serializes_in_progress_and_skips_duplicate_activation() {
        let dir_guard = TempDir::new().unwrap();
        let release_file = dir_guard.path().join("release");
        let harness = ShellHarness::new(
            &format!(
                concat!(
                    "printf 'run %s\\n' \"$*\" >> \"$INV_FILE\"\n",
                    "while [ ! -e {} ]; do sleep 0.02; done\n",
                    "echo 'watchdog restored system'\n",
                    "exit 0\n",
                ),
                shell_quote(release_file.to_str().unwrap())
            ),
            "exit 0",
        );
        let paths = harness.paths("tx-wd-ok");
        fs::write(&paths.confirm_lock, "").unwrap();
        fs::write(&harness.watchdog_active_flag, "").unwrap();

        let wd_script = build_watchdog_script(&WatchdogScriptOpts {
            paths: &paths,
            prev_system: harness.prev_sys.to_str().unwrap(),
            restore_profile: harness.prev_sys.to_str().unwrap(),
            timeout_secs: 0,
            rollback_timeout_secs: 30,
            lock_json: r#"{"run_id":"r2"}"#,
            run_id: "r2",
            path_env: &harness.path_env,
        });
        let wd_child = Command::new("/bin/sh")
            .arg("-c")
            .arg(&wd_script)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while !Path::new(&paths.rollback_started).exists() {
            assert!(Instant::now() < deadline, "watchdog never entered rollback_started");
            std::thread::sleep(Duration::from_millis(10));
        }

        assert!(!Path::new(&paths.rolledback_ok).exists());
        let probe_cmd = build_recovery_probe_cmd(&RecoveryProbeOpts {
            paths: &paths,
            expected_system: harness.prev_sys.to_str().unwrap(),
            expected_profile: None,
            prev_boot_id: "boot-1",
            require_marker: true,
            path_env: &harness.path_env,
        });
        let probe_exec = Command::new("/bin/sh")
            .arg("-c")
            .arg(&probe_cmd)
            .output()
            .unwrap();
        let probe_res = parse_recovery_probe_output(
            probe_exec.status.code().unwrap_or(1),
            &String::from_utf8_lossy(&probe_exec.stdout),
            &String::from_utf8_lossy(&probe_exec.stderr),
            harness.prev_sys.to_str().unwrap(),
        );
        assert_eq!(probe_res, RecoveryProbe::InProgress);

        let ctrl_script = build_controller_rollback_script(&ControllerRollbackOpts {
            paths: &paths,
            prev_system: harness.prev_sys.to_str().unwrap(),
            restore_profile: harness.prev_sys.to_str().unwrap(),
            rollback_timeout_secs: 30,
            lock_wait_secs: 10,
            lock_json: r#"{"run_id":"r2"}"#,
            run_id: "r2",
            path_env: &harness.path_env,
        });
        let ctrl_child = Command::new("/bin/sh")
            .arg("-c")
            .arg(&ctrl_script)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        fs::write(&release_file, "go").unwrap();
        let wd_out = wd_child.wait_with_output().unwrap();
        let ctrl_out = ctrl_child.wait_with_output().unwrap();

        assert_eq!(wd_out.status.code(), Some(0));
        assert_eq!(ctrl_out.status.code(), Some(0));
        let report = parse_controller_rollback_output(
            0,
            &String::from_utf8_lossy(&ctrl_out.stdout),
            &String::from_utf8_lossy(&ctrl_out.stderr),
        );
        assert!(report.script_reached);
        assert!(report.watchdog_succeeded);
        assert_eq!(harness.invocation_count(), 1);
        assert!(Path::new(&paths.rolledback_ok).exists());
    }

    #[test]
    fn commit_script_manages_boot_dirty_across_ok_failed_started_normal_and_partial_boot() {
        let harness = ShellHarness::new(
            concat!(
                "if [ \"$1\" = 'boot' ] && [ -e \"$INV_FILE.fail-restore\" ]; then\n",
                "  echo 'error: restore boot failed' >&2\n",
                "  exit 11\n",
                "fi\n",
                "exit 0\n",
            ),
            concat!(
                "if [ \"$1\" = 'boot' ] && [ -e \"$INV_FILE.fail-boot\" ]; then\n",
                "  echo 'error: bootloader install failed' >&2\n",
                "  exit 9\n",
                "fi\n",
                "exit 0\n",
            ),
        );

        let fail_boot_flag = PathBuf::from(format!("{}.fail-boot", harness.invocations_file.display()));
        let fail_restore_flag =
            PathBuf::from(format!("{}.fail-restore", harness.invocations_file.display()));
        fs::write(&fail_boot_flag, "").unwrap();
        fs::write(&fail_restore_flag, "").unwrap();
        fs::write(&harness.watchdog_active_flag, "").unwrap();

        let dirty_paths = harness.paths("tx-commit-dirty");
        fs::write(&dirty_paths.confirm_lock, "").unwrap();
        fs::write(&dirty_paths.lock_path, r#"{"run_id":"r3"}"#).unwrap();
        let dirty_cmd = build_commit_script(&CommitScriptOpts {
            paths: &dirty_paths,
            new_system: harness.new_sys.to_str().unwrap(),
            restore_profile: Some(harness.prev_sys.to_str().unwrap()),
            is_switch: true,
            lock_wait_secs: 5,
            run_id: "r3",
            path_env: &harness.path_env,
        });
        let dirty_out = Command::new("/bin/sh").arg("-c").arg(&dirty_cmd).output().unwrap();
        assert_eq!(dirty_out.status.code(), Some(9));
        assert!(
            String::from_utf8_lossy(&dirty_out.stderr)
                .contains("PLUTO_COMMIT_FAILED:boot_rc=9:restore_rc=11")
        );
        assert_eq!(
            fs::read_link(&dirty_paths.system_profile).unwrap(),
            harness.prev_sys
        );
        assert!(Path::new(&dirty_paths.boot_dirty).exists());
        assert!(harness.watchdog_active_flag.exists());

        let probe_cmd = build_recovery_probe_cmd(&RecoveryProbeOpts {
            paths: &dirty_paths,
            expected_system: harness.prev_sys.to_str().unwrap(),
            expected_profile: Some(harness.prev_sys.to_str().unwrap()),
            prev_boot_id: "boot-1",
            require_marker: false,
            path_env: &harness.path_env,
        });
        let probe_exec = Command::new("/bin/sh").arg("-c").arg(&probe_cmd).output().unwrap();
        assert_eq!(
            parse_recovery_probe_output(
                probe_exec.status.code().unwrap_or(1),
                &String::from_utf8_lossy(&probe_exec.stdout),
                &String::from_utf8_lossy(&probe_exec.stderr),
                harness.prev_sys.to_str().unwrap(),
            ),
            RecoveryProbe::BootDirty
        );

        fs::remove_file(&fail_boot_flag).unwrap();
        fs::remove_file(&fail_restore_flag).unwrap();
        let ok_paths = harness.paths("tx-commit-normal");
        fs::write(&ok_paths.confirm_lock, "").unwrap();
        fs::write(&ok_paths.lock_path, r#"{"run_id":"r3"}"#).unwrap();
        let ok_cmd = build_commit_script(&CommitScriptOpts {
            paths: &ok_paths,
            new_system: harness.new_sys.to_str().unwrap(),
            restore_profile: Some(harness.prev_sys.to_str().unwrap()),
            is_switch: true,
            lock_wait_secs: 5,
            run_id: "r3",
            path_env: &harness.path_env,
        });
        let ok_out = Command::new("/bin/sh").arg("-c").arg(&ok_cmd).output().unwrap();
        assert_eq!(ok_out.status.code(), Some(0));
        assert!(!Path::new(&ok_paths.boot_dirty).exists());
        assert!(Path::new(&ok_paths.confirmed).exists());
        assert_eq!(
            fs::read_link(&ok_paths.system_profile).unwrap(),
            harness.new_sys
        );
        assert!(!Path::new(&ok_paths.lock_path).exists());
    }

    #[test]
    fn script_timeout_kills_hung_step_and_lock_wait_expires_with_exit_75() {
        let harness = ShellHarness::new("exit 0", "exit 0");
        let paths = harness.paths("tx-timeout-75");
        fs::write(&paths.confirm_lock, "").unwrap();

        let hung = Command::new("/bin/sh")
            .arg("-c")
            .arg(bounded_cmd(1, "sleep 10"))
            .output()
            .unwrap();
        assert_eq!(hung.status.code(), Some(124));

        let mut holder = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "export PATH={}; exec 8>>{}; flock 8; sleep 10",
                shell_quote(&harness.path_env),
                shell_quote(&paths.confirm_lock),
            ))
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let probe = Command::new("/bin/sh")
                .arg("-c")
                .arg(format!(
                    "export PATH={}; exec 8<{}; flock -n 8",
                    shell_quote(&harness.path_env),
                    shell_quote(&paths.confirm_lock),
                ))
                .status()
                .unwrap();
            if !probe.success() {
                break;
            }
            assert!(Instant::now() < deadline, "lock holder never acquired confirm_lock");
            std::thread::sleep(Duration::from_millis(10));
        }

        let commit_cmd = build_commit_script(&CommitScriptOpts {
            paths: &paths,
            new_system: harness.new_sys.to_str().unwrap(),
            restore_profile: Some(harness.prev_sys.to_str().unwrap()),
            is_switch: true,
            lock_wait_secs: 1,
            run_id: "r75",
            path_env: &harness.path_env,
        });
        let commit_out = Command::new("/bin/sh")
            .arg("-c")
            .arg(&commit_cmd)
            .output()
            .unwrap();
        assert_eq!(commit_out.status.code(), Some(75));

        let rb_cmd = build_controller_rollback_script(&ControllerRollbackOpts {
            paths: &paths,
            prev_system: harness.prev_sys.to_str().unwrap(),
            restore_profile: harness.prev_sys.to_str().unwrap(),
            rollback_timeout_secs: 10,
            lock_wait_secs: 1,
            lock_json: r#"{"run_id":"r75"}"#,
            run_id: "r75",
            path_env: &harness.path_env,
        });
        let rb_out = Command::new("/bin/sh")
            .arg("-c")
            .arg(&rb_cmd)
            .output()
            .unwrap();
        let _ = holder.kill();
        let _ = holder.wait();
        assert_eq!(rb_out.status.code(), Some(75));
    }

    #[tokio::test]
    async fn e2e_normal_switch_commit_through_activate_host() {
        let harness = ShellHarness::new(
            "printf 'prev %s\\n' \"$*\" >> \"$INV_FILE\"; exit 0",
            "if [ \"$1\" = 'test' ]; then ln -sfn \"$NEW_SYS\" \"$CUR_LINK\"; fi; exit 0",
        );
        let tx_id = sanitize_tx_id("run-e2e-edge-00");
        let paths = harness.paths(&tx_id);
        let ssh_script = harness.write_fake_ssh("");

        let (tx, _rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-00", &harness.new_sys, ApplyAction::Switch, false);

        let outcome = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap();
        assert_eq!(outcome.status, ActivateStatus::Committed);
        assert_eq!(harness.invocation_count(), 0);
        assert_eq!(fs::read_link(&paths.current_system_link).unwrap(), harness.new_sys);
        assert_eq!(fs::read_link(&paths.system_profile).unwrap(), harness.new_sys);
        assert!(!Path::new(&paths.confirmed).exists());
        assert!(!Path::new(&paths.confirm_lock).exists());
        assert!(!Path::new(&paths.boot_dirty).exists());
        assert!(!Path::new(&paths.lock_path).exists());
        assert!(!harness.watchdog_active_flag.exists());
    }

    #[tokio::test]
    async fn e2e_sigterm_with_zero_exit_triggers_real_rollback_and_retains_ssh_in_summary_and_replay() {
        let harness = ShellHarness::new(
            "ln -sfn \"$PREV_SYS\" \"$CUR_LINK\"; echo 'restored prev'; exit 0",
            "exit 0",
        );
        let tx_id = sanitize_tx_id("run-e2e-edge-01");
        harness.set_activate_override(concat!(
            "echo '          Finished with result: success' >&2\n",
            "echo 'Main processes terminated with: code=killed, status=15/TERM' >&2\n",
            "exit 0\n",
        ));
        let ssh_script = harness.write_fake_ssh(
            r#"
case "$CMD" in
  *PLUTO_PROBE=*)
    echo "Connection timed out" >&2
    exit 255
    ;;
esac
"#,
        );

        let (tx, mut rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-01", &harness.new_sys, ApplyAction::Switch, false);

        tx.emit(PlutoEvent::RunStarted {
            run_id: req.run_id.clone(),
            hive: "edge-lab".to_string(),
            git_rev: "deadbeef".to_string(),
            mode: DeployMode::Apply,
        });
        tx.emit(PlutoEvent::HostDiscovered {
            host: req.host_name.clone(),
            wave: 1,
            arch: "x86_64-linux".to_string(),
            build_on_target: false,
        });

        let err = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap_err();
        assert!(matches!(err, ActivateError::RollbackFailed { .. }));
        tx.emit(PlutoEvent::RunFinished {
            exit_code: 1,
            duration_ms: 1000,
        });
        drop(ssh);
        drop(tx);

        let events = drain_events(&mut rx).await;
        assert!(
            !events
                .iter()
                .any(|e| matches!(&e.event, PlutoEvent::HostLog { line, .. } if line.contains("PLUTO_")))
        );

        let mut rec = RunRecorder::create_in(harness.dir.path(), "run-sigterm").unwrap();
        for env in &events {
            rec.record(env).unwrap();
        }
        let replayed = load_run_log(rec.path()).unwrap();
        let mut state = AppState::default();
        for env in &replayed {
            state.apply(env);
        }

        let summary = format_apply_summary(&state, true);
        let interrupted_pos = summary
            .find("switch-to-configuration test interrupted (code=killed, status=15/TERM)")
            .expect("summary must identify interrupted activation");
        let ssh_pos = summary
            .find("check 'recovery-ssh' failed: fresh SSH exited with 255: Connection timed out")
            .expect("summary must retain subsequent SSH check");
        assert!(interrupted_pos < ssh_pos);
    }

    #[tokio::test]
    async fn e2e_connection_loss_after_real_controller_rollback_recovers_via_retained_ok_marker() {
        let harness = ShellHarness::new(
            "printf 'rb\\n' >> \"$INV_FILE\"; ln -sfn \"$PREV_SYS\" \"$CUR_LINK\"; exit 0",
            "exit 1",
        );
        let tx_id = sanitize_tx_id("run-e2e-edge-02");
        let paths = harness.paths(&tx_id);
        harness.set_activate_override(concat!(
            "echo '          Finished with result: timeout' >&2\n",
            "echo 'Main processes terminated with: code=killed, status=15/TERM' >&2\n",
            "exit 1\n",
        ));
        let ssh_script = harness.write_fake_ssh(
            r#"
case "$CMD" in
  *PLUTO_CONTROLLER_ROLLBACK_DONE:*)
    /bin/sh -c "$CMD" >/dev/null 2>&1
    echo "Connection closed by remote host" >&2
    exit 255
    ;;
esac
"#,
        );

        let (tx, _rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-02", &harness.new_sys, ApplyAction::Switch, false);

        let outcome = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap();
        assert_eq!(outcome.status, ActivateStatus::RolledBack);
        assert_eq!(harness.invocation_count(), 1);
        assert!(!Path::new(&paths.rolledback_ok).exists());
        assert!(!Path::new(&paths.confirm_lock).exists());
        assert!(!Path::new(&paths.lock_path).exists());
    }

    #[tokio::test]
    async fn e2e_partial_commit_with_failed_boot_restore_stays_failed_via_boot_dirty() {
        let harness = ShellHarness::new(
            concat!(
                "if [ \"$1\" = 'boot' ]; then echo 'error: esp full' >&2; exit 11; fi\n",
                "ln -sfn \"$PREV_SYS\" \"$CUR_LINK\"; exit 0\n",
            ),
            concat!(
                "if [ \"$1\" = 'boot' ]; then echo 'error: esp full' >&2; exit 9; fi\n",
                "ln -sfn \"$NEW_SYS\" \"$CUR_LINK\"; exit 0\n",
            ),
        );
        let tx_id = sanitize_tx_id("run-e2e-edge-05");
        let paths = harness.paths(&tx_id);
        let ssh_script = harness.write_fake_ssh(&format!(
            r#"
case "$CMD" in
  *PLUTO_PROBE=*)
    if [ ! -e {wake} ] && [ -e {flag} ]; then
      : > {wake}
      while [ -e {flag} ]; do sleep 0.02; done
    fi
    ;;
esac
"#,
            wake = shell_quote(harness.watchdog_wake_file.to_str().unwrap()),
            flag = shell_quote(harness.watchdog_active_flag.to_str().unwrap()),
        ));

        let (tx, _rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-05", &harness.new_sys, ApplyAction::Switch, false);

        let err = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap_err();
        assert!(matches!(err, ActivateError::RollbackFailed { .. }));
        assert!(err.to_string().contains("bootloader restore failed with 11"));
        assert!(Path::new(&paths.boot_dirty).exists());
        assert_eq!(fs::read_link(&paths.system_profile).unwrap(), harness.prev_sys);
        assert!(harness.watchdog_wake_file.exists());
    }

    #[tokio::test]
    async fn e2e_commit_ssh_255_polls_real_lock_and_survives_sigpipe() {
        let dir_guard = TempDir::new().unwrap();
        let boot_started = dir_guard.path().join("boot-started");
        let boot_release = dir_guard.path().join("boot-release");
        let probe_log = dir_guard.path().join("probe-results");
        let harness = ShellHarness::new(
            "exit 0",
            &format!(
                concat!(
                    "if [ \"$1\" = 'test' ]; then ln -sfn \"$NEW_SYS\" \"$CUR_LINK\"; exit 0; fi\n",
                    "echo 'starting bootloader install'\n",
                    ": > {started}\n",
                    "while [ ! -e {release} ]; do sleep 0.02; done\n",
                    "echo 'bootloader install completed after SSH drop'\n",
                    "exit 0\n",
                ),
                started = shell_quote(boot_started.to_str().unwrap()),
                release = shell_quote(boot_release.to_str().unwrap()),
            ),
        );
        let tx_id = sanitize_tx_id("run-e2e-edge-07");
        let paths = harness.paths(&tx_id);
        let ssh_script = harness.write_fake_ssh(&format!(
            r#"
PROBES={probes}
case "$CMD" in
  *PLUTO_COMMIT_FAILED:*)
    ( /bin/sh -c "$CMD" </dev/null 2>&1 | true ) >/dev/null 2>&1 &
    while [ ! -e {started} ]; do sleep 0.02; done
    echo "Connection reset" >&2
    exit 255
    ;;
  *STATE=COMMITTED*)
    out=$(/bin/sh -c "$CMD")
    rc=$?
    printf '%s\n' "$out" >> "$PROBES"
    printf '%s\n' "$out"
    if [ "$out" = 'STATE=IN_PROGRESS' ]; then
      : > {release}
    fi
    exit "$rc"
    ;;
esac
"#,
            probes = shell_quote(probe_log.to_str().unwrap()),
            started = shell_quote(boot_started.to_str().unwrap()),
            release = shell_quote(boot_release.to_str().unwrap()),
        ));

        let (tx, _rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-07", &harness.new_sys, ApplyAction::Switch, false);

        let outcome = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap();
        assert_eq!(outcome.status, ActivateStatus::Committed);
        let states: Vec<String> = fs::read_to_string(&probe_log)
            .unwrap()
            .lines()
            .map(ToString::to_string)
            .collect();
        assert!(states.first().map(String::as_str) == Some("STATE=IN_PROGRESS"));
        assert!(states.last().map(String::as_str) == Some("STATE=COMMITTED"));
        assert_eq!(fs::read_link(&paths.system_profile).unwrap(), harness.new_sys);
        assert!(!Path::new(&paths.confirmed).exists());
        assert!(!Path::new(&paths.confirm_lock).exists());
        assert!(!Path::new(&paths.lock_path).exists());
    }

    #[tokio::test]
    async fn e2e_commit_outage_past_poll_limit_does_not_rollback_committed_host() {
        for fail_ctrl_mux in [false, true] {
            let harness = ShellHarness::new(
                "printf 'rb %s\\n' \"$*\" >> \"$INV_FILE\"; ln -sfn \"$PREV_SYS\" \"$CUR_LINK\"; exit 0",
                "if [ \"$1\" = 'test' ]; then ln -sfn \"$NEW_SYS\" \"$CUR_LINK\"; fi; exit 0",
            );
            let host = if fail_ctrl_mux { "edge-07b" } else { "edge-07a" };
            let tx_id = sanitize_tx_id(&format!("run-e2e-{host}"));
            let paths = harness.paths(&tx_id);
            let ctrl_fail_branch = if fail_ctrl_mux {
                concat!(
                    "  *PLUTO_CONTROLLER_ROLLBACK_DONE:*)\n",
                    "    if [ \"$FRESH\" -eq 0 ]; then echo 'mux dead' >&2; exit 255; fi\n",
                    "    ;;\n",
                )
            } else {
                ""
            };
            let ssh_script = harness.write_fake_ssh(&format!(
                concat!(
                    "case \"$CMD\" in\n",
                    "  *PLUTO_COMMIT_FAILED:*)\n",
                    "    /bin/sh -c \"$CMD\" >/dev/null 2>&1\n",
                    "    echo 'Connection timed out' >&2\n",
                    "    exit 255\n",
                    "    ;;\n",
                    "  *STATE=COMMITTED*)\n",
                    "    echo 'Network is unreachable' >&2\n",
                    "    exit 255\n",
                    "    ;;\n",
                    "{ctrl_fail}",
                    "esac\n",
                ),
                ctrl_fail = ctrl_fail_branch,
            ));

            let (tx, _rx) = EventBus::channel();
            let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
            let req = sample_request(host, &harness.new_sys, ApplyAction::Switch, false);

            let outcome = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
                .await
                .unwrap();
            assert_eq!(outcome.status, ActivateStatus::Committed);
            assert_eq!(harness.invocation_count(), 0);
            assert_eq!(fs::read_link(&paths.current_system_link).unwrap(), harness.new_sys);
            assert_eq!(fs::read_link(&paths.system_profile).unwrap(), harness.new_sys);
            assert!(!Path::new(&paths.confirmed).exists());
            assert!(!Path::new(&paths.confirm_lock).exists());
            assert!(!Path::new(&paths.lock_path).exists());
        }
    }

    #[tokio::test]
    async fn e2e_reboot_during_partial_commit_restores_profile_without_boot_dirty() {
        let harness = ShellHarness::new(
            concat!(
                "printf '%s\\n' \"$1\" >> \"$INV_FILE\"\n",
                "if [ \"$1\" = 'test' ]; then ln -sfn \"$PREV_SYS\" \"$CUR_LINK\"; fi\n",
                "exit 0\n",
            ),
            "if [ \"$1\" = 'test' ]; then ln -sfn \"$NEW_SYS\" \"$CUR_LINK\"; fi; exit 0",
        );
        let tx_id = sanitize_tx_id("run-e2e-edge-13");
        let paths = harness.paths(&tx_id);
        let ssh_script = harness.write_fake_ssh(&format!(
            r#"
case "$CMD" in
  *PLUTO_COMMIT_FAILED:*)
    nix-env -p {prof} --set {new_sys}
    ln -sfn {prev_sys} {cur}
    printf 'boot-2\n' > {boot_id}
    systemctl stop {wd} 2>/dev/null || true
    rm -f {markers} {confirm_lock} {lock}
    echo "Connection reset by peer" >&2
    exit 255
    ;;
esac
"#,
            prof = shell_quote(&paths.system_profile),
            new_sys = shell_quote(harness.new_sys.to_str().unwrap()),
            prev_sys = shell_quote(harness.prev_sys.to_str().unwrap()),
            cur = shell_quote(&paths.current_system_link),
            boot_id = shell_quote(&paths.boot_id_path),
            wd = shell_quote(&paths.watchdog_unit),
            markers = paths.tx_markers_quoted(),
            confirm_lock = shell_quote(&paths.confirm_lock),
            lock = shell_quote(&paths.lock_path),
        ));

        let (tx, _rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-13", &harness.new_sys, ApplyAction::Switch, false);

        let outcome = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap();
        assert_eq!(outcome.status, ActivateStatus::RolledBack);
        assert_eq!(fs::read_link(&paths.system_profile).unwrap(), harness.prev_sys);
        assert_eq!(fs::read_link(&paths.current_system_link).unwrap(), harness.prev_sys);
        let calls = fs::read_to_string(&harness.invocations_file).unwrap();
        assert!(calls.lines().any(|l| l == "boot"), "expected boot restore, got: {calls}");
        assert!(!Path::new(&paths.lock_path).exists());
    }

    #[tokio::test]
    async fn e2e_boot_only_commit_failure_restore_and_ssh_drop_recovery() {
        let ok_harness = ShellHarness::new("exit 0", "exit 0");
        let tx_ok = sanitize_tx_id("run-e2e-boot-ok");
        let ok_paths = ok_harness.paths(&tx_ok);
        let (tx, _rx) = EventBus::channel();
        let ok_ssh =
            SshClient::with_sh_script(ok_harness.write_fake_ssh(""), Some(tx.clone())).unwrap();
        let ok_req = sample_request("boot-ok", &ok_harness.new_sys, ApplyAction::Boot, false);
        let ok_out = activate_host_with_env(&ok_ssh, &ok_req, &tx, ok_harness.env(&tx_ok))
            .await
            .unwrap();
        assert_eq!(ok_out.status, ActivateStatus::Committed);
        assert_eq!(fs::read_link(&ok_paths.system_profile).unwrap(), ok_harness.new_sys);
        assert!(!Path::new(&ok_paths.confirmed).exists());
        assert!(!Path::new(&ok_paths.lock_path).exists());

        let fail_harness = ShellHarness::new(
            "echo 'error: restore failed' >&2; exit 11",
            "echo 'error: esp full' >&2; exit 9",
        );
        let tx_fail = sanitize_tx_id("run-e2e-boot-fail");
        let fail_paths = fail_harness.paths(&tx_fail);
        let fail_ssh =
            SshClient::with_sh_script(fail_harness.write_fake_ssh(""), Some(tx.clone())).unwrap();
        let fail_req = sample_request("boot-fail", &fail_harness.new_sys, ApplyAction::Boot, false);
        let fail_err = activate_host_with_env(&fail_ssh, &fail_req, &tx, fail_harness.env(&tx_fail))
            .await
            .unwrap_err();
        let msg = fail_err.to_string();
        assert!(msg.contains("exited with 9"), "got: {msg}");
        assert!(msg.contains("bootloader restore failed with 11"), "got: {msg}");
        assert!(Path::new(&fail_paths.boot_dirty).exists());
        assert!(!Path::new(&fail_paths.lock_path).exists());

        let dir_guard = TempDir::new().unwrap();
        let started = dir_guard.path().join("boot-only-started");
        let release = dir_guard.path().join("boot-only-release");
        let probe_log = dir_guard.path().join("boot-only-probes");
        let drop_harness = ShellHarness::new(
            "exit 0",
            &format!(
                concat!(
                    "echo 'writing boot entries'\n",
                    ": > {started}\n",
                    "while [ ! -e {release} ]; do sleep 0.02; done\n",
                    "echo 'boot entries finished after drop'\n",
                    "exit 0\n",
                ),
                started = shell_quote(started.to_str().unwrap()),
                release = shell_quote(release.to_str().unwrap()),
            ),
        );
        let tx_drop = sanitize_tx_id("run-e2e-boot-drop");
        let drop_paths = drop_harness.paths(&tx_drop);
        let drop_ssh_script = drop_harness.write_fake_ssh(&format!(
            r#"
PROBES={probes}
case "$CMD" in
  *PLUTO_COMMIT_FAILED:*)
    ( /bin/sh -c "$CMD" </dev/null 2>&1 | true ) >/dev/null 2>&1 &
    while [ ! -e {started} ]; do sleep 0.02; done
    echo "Connection reset by peer" >&2
    exit 255
    ;;
  *STATE=RESTORED*)
    out=$(/bin/sh -c "$CMD")
    rc=$?
    printf '%s\n' "$out" >> "$PROBES"
    printf '%s\n' "$out"
    if [ "$out" = 'STATE=IN_PROGRESS' ]; then
      : > {release}
    fi
    exit "$rc"
    ;;
esac
"#,
            probes = shell_quote(probe_log.to_str().unwrap()),
            started = shell_quote(started.to_str().unwrap()),
            release = shell_quote(release.to_str().unwrap()),
        ));
        let drop_ssh = SshClient::with_sh_script(drop_ssh_script, Some(tx.clone())).unwrap();
        let drop_req = sample_request("boot-drop", &drop_harness.new_sys, ApplyAction::Boot, false);
        let drop_out =
            activate_host_with_env(&drop_ssh, &drop_req, &tx, drop_harness.env(&tx_drop))
                .await
                .unwrap();
        assert_eq!(drop_out.status, ActivateStatus::Committed);
        let states: Vec<String> = fs::read_to_string(&probe_log)
            .unwrap()
            .lines()
            .map(ToString::to_string)
            .collect();
        assert!(states.first().map(String::as_str) == Some("STATE=IN_PROGRESS"));
        assert!(states.last().map(String::as_str) == Some("STATE=COMMITTED"));
        assert_eq!(fs::read_link(&drop_paths.system_profile).unwrap(), drop_harness.new_sys);
        assert!(!Path::new(&drop_paths.confirmed).exists());
        assert!(!Path::new(&drop_paths.lock_path).exists());
    }

    #[tokio::test]
    async fn e2e_boot_only_reboot_during_install_fails_and_reboot_into_new_commits() {
        let (tx, _rx) = EventBus::channel();

        let partial_harness = ShellHarness::new("exit 0", "exit 0");
        let tx_partial = sanitize_tx_id("run-e2e-boot-reboot-partial");
        let partial_paths = partial_harness.paths(&tx_partial);
        let partial_ssh_script = partial_harness.write_fake_ssh(&format!(
            r#"
case "$CMD" in
  *PLUTO_COMMIT_FAILED:*)
    nix-env -p {prof} --set {new_sys}
    ln -sfn {prev_sys} {cur}
    printf 'boot-2\n' > {boot_id}
    rm -f {markers} {lock}
    echo "Connection reset by peer" >&2
    exit 255
    ;;
esac
"#,
            prof = shell_quote(&partial_paths.system_profile),
            new_sys = shell_quote(partial_harness.new_sys.to_str().unwrap()),
            prev_sys = shell_quote(partial_harness.prev_sys.to_str().unwrap()),
            cur = shell_quote(&partial_paths.current_system_link),
            boot_id = shell_quote(&partial_paths.boot_id_path),
            markers = partial_paths.tx_markers_quoted(),
            lock = shell_quote(&partial_paths.lock_path),
        ));
        let partial_ssh = SshClient::with_sh_script(partial_ssh_script, Some(tx.clone())).unwrap();
        let partial_req =
            sample_request("boot-reboot-partial", &partial_harness.new_sys, ApplyAction::Boot, false);
        let err = activate_host_with_env(
            &partial_ssh,
            &partial_req,
            &tx,
            partial_harness.env(&tx_partial),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ActivateError::ActivationFailed { .. }));
        assert!(err.to_string().contains("STATE=UNKNOWN"), "got: {err}");

        let ok_harness = ShellHarness::new("exit 0", "exit 0");
        let tx_ok = sanitize_tx_id("run-e2e-boot-reboot-ok");
        let ok_paths = ok_harness.paths(&tx_ok);
        let ok_ssh_script = ok_harness.write_fake_ssh(&format!(
            r#"
case "$CMD" in
  *PLUTO_COMMIT_FAILED:*)
    nix-env -p {prof} --set {new_sys}
    ln -sfn {new_sys} {cur}
    printf 'boot-2\n' > {boot_id}
    rm -f {markers} {lock}
    echo "Connection reset by peer" >&2
    exit 255
    ;;
esac
"#,
            prof = shell_quote(&ok_paths.system_profile),
            new_sys = shell_quote(ok_harness.new_sys.to_str().unwrap()),
            cur = shell_quote(&ok_paths.current_system_link),
            boot_id = shell_quote(&ok_paths.boot_id_path),
            markers = ok_paths.tx_markers_quoted(),
            lock = shell_quote(&ok_paths.lock_path),
        ));
        let ok_ssh = SshClient::with_sh_script(ok_ssh_script, Some(tx.clone())).unwrap();
        let ok_req = sample_request("boot-reboot-ok", &ok_harness.new_sys, ApplyAction::Boot, false);
        let outcome = activate_host_with_env(&ok_ssh, &ok_req, &tx, ok_harness.env(&tx_ok))
            .await
            .unwrap();
        assert_eq!(outcome.status, ActivateStatus::Committed);
    }

    #[tokio::test]
    async fn e2e_rollback_exit_4_reports_previous_generation_active_instead_of_not_recovered() {
        let harness = ShellHarness::new(
            concat!(
                "count=0\n",
                "[ -f \"$INV_FILE\" ] && count=$(wc -l < \"$INV_FILE\" | tr -d ' ')\n",
                "count=$((count + 1))\n",
                "printf '%s\\n' \"$count\" >> \"$INV_FILE\"\n",
                "ln -sfn \"$PREV_SYS\" \"$CUR_LINK\"\n",
                "if [ \"$count\" -eq 1 ]; then echo 'error: first failure' >&2; exit 17; fi\n",
                "echo 'warning: the following units failed: foo.service' >&2\n",
                "exit 4\n",
            ),
            "exit 1",
        );
        let tx_id = sanitize_tx_id("run-e2e-edge-08");
        harness.set_activate_override(&format!(
            concat!(
                ": > {wake}\n",
                "while [ -e {flag} ]; do sleep 0.02; done\n",
                "echo '          Finished with result: timeout' >&2\n",
                "echo 'Main processes terminated with: code=killed, status=15/TERM' >&2\n",
                "exit 1\n",
            ),
            wake = shell_quote(harness.watchdog_wake_file.to_str().unwrap()),
            flag = shell_quote(harness.watchdog_active_flag.to_str().unwrap()),
        ));
        let ssh_script = harness.write_fake_ssh("");

        let (tx, _rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-08", &harness.new_sys, ApplyAction::Switch, false);

        let err = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("is active, but rollback exited with 4"), "got: {msg}");
        assert!(!msg.contains("host did not recover"), "got: {msg}");
    }

    #[tokio::test]
    async fn e2e_controller_retry_aborts_when_another_deployment_holds_lock() {
        let harness = ShellHarness::new(
            concat!(
                "count=0\n",
                "[ -f \"$INV_FILE\" ] && count=$(wc -l < \"$INV_FILE\" | tr -d ' ')\n",
                "count=$((count + 1))\n",
                "printf '%s\\n' \"$count\" >> \"$INV_FILE\"\n",
                "exit 17\n",
            ),
            "exit 1",
        );
        let tx_id = sanitize_tx_id("run-e2e-edge-09");
        let paths = harness.paths(&tx_id);
        let holder_pid_file = harness.root.join("other-lock.pid");
        let holder_ready = harness.root.join("other-lock.ready");
        harness.set_activate_override(&format!(
            concat!(
                ": > {wake}\n",
                "while [ -e {flag} ]; do sleep 0.02; done\n",
                "(\n",
                "  exec 9>>{lock}\n",
                "  flock 9\n",
                "  printf '{{\"run_id\":\"other-deploy\"}}\\n' > {lock}\n",
                "  : > {ready}\n",
                "  sleep 10\n",
                ") </dev/null >/dev/null 2>&1 &\n",
                "echo $! > {pid_file}\n",
                "while [ ! -e {ready} ]; do sleep 0.02; done\n",
                "echo '          Finished with result: timeout' >&2\n",
                "echo 'Main processes terminated with: code=killed, status=15/TERM' >&2\n",
                "exit 1\n",
            ),
            wake = shell_quote(harness.watchdog_wake_file.to_str().unwrap()),
            flag = shell_quote(harness.watchdog_active_flag.to_str().unwrap()),
            lock = shell_quote(&paths.lock_path),
            ready = shell_quote(holder_ready.to_str().unwrap()),
            pid_file = shell_quote(holder_pid_file.to_str().unwrap()),
        ));
        let ssh_script = harness.write_fake_ssh("");

        let (tx, _rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-09", &harness.new_sys, ApplyAction::Switch, false);

        let err = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap_err();
        if let Ok(pid) = fs::read_to_string(&holder_pid_file) {
            let pid = pid.trim();
            if !pid.is_empty() {
                let _ = Command::new("/bin/sh")
                    .arg("-c")
                    .arg(format!("kill -9 {pid} 2>/dev/null || true"))
                    .status();
            }
        }

        assert!(err.to_string().contains("another deployment holds the lock"));
        assert_eq!(harness.invocation_count(), 1);
        assert!(Path::new(&paths.lock_path).exists());
    }

    #[tokio::test]
    async fn e2e_controller_failure_leaves_live_watchdog_to_recover_host() {
        let harness = ShellHarness::new(
            r#"
count=0
[ -f "$INV_FILE" ] && count=$(wc -l < "$INV_FILE" | tr -d ' ')
count=$((count + 1))
printf '%s\n' "$count" >> "$INV_FILE"
if [ "$count" -eq 1 ]; then
  echo "error: first controller attempt failed" >&2
  exit 17
fi
ln -sfn "$PREV_SYS" "$CUR_LINK"
exit 0
"#,
            "exit 1",
        );
        let tx_id = sanitize_tx_id("run-e2e-edge-10");
        let paths = harness.paths(&tx_id);
        harness.set_activate_override(concat!(
            "echo '          Finished with result: timeout' >&2\n",
            "echo 'Main processes terminated with: code=killed, status=15/TERM' >&2\n",
            "exit 1\n",
        ));
        let ssh_script = harness.write_fake_ssh(&format!(
            r#"
case "$CMD" in
  *PLUTO_PROBE=*)
    if [ ! -e {wake} ] && [ -e {flag} ]; then
      : > {wake}
      while [ -e {flag} ]; do sleep 0.02; done
    fi
    ;;
esac
"#,
            wake = shell_quote(harness.watchdog_wake_file.to_str().unwrap()),
            flag = shell_quote(harness.watchdog_active_flag.to_str().unwrap()),
        ));

        let (tx, _rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-10", &harness.new_sys, ApplyAction::Switch, false);

        let outcome = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap();
        assert_eq!(outcome.status, ActivateStatus::RolledBack);
        assert_eq!(harness.invocation_count(), 2);
        assert!(harness.watchdog_wake_file.exists());
        assert!(!Path::new(&paths.lock_path).exists());
    }

    #[tokio::test]
    async fn e2e_no_rollback_sigterm_emits_failed_phase_and_keeps_lock_while_unit_active() {
        let harness = ShellHarness::new("exit 0", "exit 0");
        let tx_id = sanitize_tx_id("run-e2e-edge-06");
        let paths = harness.paths(&tx_id);
        harness.set_activate_override(concat!(
            "echo '          Finished with result: success' >&2\n",
            "echo 'Main processes terminated with: code=killed, status=15/TERM' >&2\n",
            "exit 0\n",
        ));
        let ssh_script = harness.write_fake_ssh("");

        let (tx, mut rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-06", &harness.new_sys, ApplyAction::Switch, true);

        let err = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("code=killed, status=15/TERM"));
        assert!(!Path::new(&paths.lock_path).exists());
        assert_eq!(fs::read_link(&paths.system_profile).unwrap(), harness.new_sys);

        fs::write(&harness.activate_active_flag, "").unwrap();
        let err_active = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap_err();
        assert!(err_active.to_string().contains("code=killed, status=15/TERM"));
        assert!(Path::new(&paths.lock_path).exists());

        drop(ssh);
        drop(tx);

        let events = drain_events(&mut rx).await;
        assert!(events.iter().any(|e| matches!(
            &e.event,
            PlutoEvent::HostPhase {
                host,
                phase: HostPhase::Failed,
                detail: Some(d),
            } if host == "edge-06" && d.contains("code=killed, status=15/TERM")
        )));
    }

    #[tokio::test]
    async fn e2e_sudo_pam_failure_surfaces_error_and_recovers_via_real_root_watchdog() {
        let harness = ShellHarness::new(
            "printf 'wd\\n' >> \"$INV_FILE\"; ln -sfn \"$PREV_SYS\" \"$CUR_LINK\"; exit 0",
            "exit 1",
        );
        let tx_id = sanitize_tx_id("run-e2e-edge-11");
        let paths = harness.paths(&tx_id);
        harness.set_activate_override(concat!(
            "echo '          Finished with result: success' >&2\n",
            "echo 'Main processes terminated with: code=killed, status=15/TERM' >&2\n",
            "exit 0\n",
        ));
        let probes = harness.root.join("pam-probes");
        let ssh_script = harness.write_fake_ssh(&format!(
            r#"
PROBES={probes}
case "$CMD" in
  *PLUTO_CONTROLLER_ROLLBACK_DONE:*)
    echo "sudo: PAM account management error: Module is unknown" >&2
    echo "sudo: a password is required" >&2
    exit 1
    ;;
  *PLUTO_PROBE=*)
    echo 1 >> "$PROBES"
    n=$(wc -l < "$PROBES" | tr -d ' ')
    if [ "$n" -eq 1 ]; then
      : > {started}
    elif [ ! -e {wake} ]; then
      : > {wake}
      while [ -e {flag} ]; do sleep 0.02; done
    fi
    ;;
esac
"#,
            probes = shell_quote(probes.to_str().unwrap()),
            started = shell_quote(&paths.rollback_started),
            wake = shell_quote(harness.watchdog_wake_file.to_str().unwrap()),
            flag = shell_quote(harness.watchdog_active_flag.to_str().unwrap()),
        ));

        let (tx, _rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-11", &harness.new_sys, ApplyAction::Switch, false);

        let outcome = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap();
        assert_eq!(outcome.status, ActivateStatus::RolledBack);
        let detail = outcome.detail.unwrap();
        assert!(detail.contains("code=killed, status=15/TERM"));
        assert!(detail.contains("PAM account management error: Module is unknown"));
        assert_eq!(harness.invocation_count(), 1);
        assert!(!Path::new(&paths.lock_path).exists());
    }

    #[tokio::test]
    async fn e2e_watchdog_failure_followed_by_real_fresh_retry_retains_first_error_and_verifies() {
        let harness = ShellHarness::new(
            r#"
count=0
[ -f "$INV_FILE" ] && count=$(wc -l < "$INV_FILE" | tr -d ' ')
count=$((count + 1))
printf '%s\n' "$count" >> "$INV_FILE"
echo "Checking switch inhibitors... done"
if [ "$count" -eq 1 ]; then
  echo "warning: the following units failed: wpa_supplicant.service" >&2
  exit 17
fi
ln -sfn "$PREV_SYS" "$CUR_LINK"
exit 0
"#,
            "exit 1",
        );
        let tx_id = sanitize_tx_id("run-e2e-edge-12");
        let paths = harness.paths(&tx_id);
        harness.set_activate_override(&format!(
            concat!(
                ": > {wake}\n",
                "while [ -e {flag} ]; do sleep 0.02; done\n",
                "echo '          Finished with result: timeout' >&2\n",
                "echo 'Main processes terminated with: code=killed, status=15/TERM' >&2\n",
                "exit 1\n",
            ),
            wake = shell_quote(harness.watchdog_wake_file.to_str().unwrap()),
            flag = shell_quote(harness.watchdog_active_flag.to_str().unwrap()),
        ));
        let ssh_script = harness.write_fake_ssh(
            r#"
case "$CMD" in
  *PLUTO_CONTROLLER_ROLLBACK_DONE:*)
    if [ "$FRESH" -eq 0 ]; then
      echo "mux socket dropped" >&2
      exit 255
    fi
    ;;
esac
"#,
        );

        let (tx, _rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("edge-12", &harness.new_sys, ApplyAction::Switch, false);

        let outcome = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap();
        assert_eq!(outcome.status, ActivateStatus::RolledBack);
        let detail = outcome.detail.unwrap();
        assert!(detail.contains("the following units failed: wpa_supplicant.service"));
        assert!(detail.contains("controller retry succeeded"));
        assert_eq!(harness.invocation_count(), 2);
        assert!(!Path::new(&paths.rolledback_ok).exists());
        assert!(!Path::new(&paths.lock_path).exists());
    }

    #[tokio::test]
    async fn e2e_dry_run_executes_dry_activate_without_mutating_host_or_lock() {
        let harness = ShellHarness::new(
            "printf 'prev %s\\n' \"$*\" >> \"$INV_FILE\"; exit 0",
            concat!(
                "printf 'new %s\\n' \"$*\" >> \"$INV_FILE\"\n",
                "echo 'would activate the configuration...' >&2\n",
                "echo 'would reload the following units: dbus.service' >&2\n",
                "echo 'would restart the following units: nginx.service' >&2\n",
                "exit 0\n",
            ),
        );
        let tx_id = sanitize_tx_id("run-e2e-dry-01");
        let paths = harness.paths(&tx_id);
        let ssh_script = harness.write_fake_ssh("");

        let (tx, mut rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("dry-01", &harness.new_sys, ApplyAction::DryRun, false);

        tx.emit(PlutoEvent::RunStarted {
            run_id: req.run_id.clone(),
            hive: "lab".to_string(),
            git_rev: "deadbeef".to_string(),
            mode: DeployMode::Apply,
        });
        tx.emit(PlutoEvent::HostDiscovered {
            host: req.host_name.clone(),
            wave: 1,
            arch: "x86_64-linux".to_string(),
            build_on_target: false,
        });

        let outcome = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap();
        assert_eq!(outcome.status, ActivateStatus::Committed);
        assert_eq!(outcome.detail.as_deref(), Some("dry-run"));
        assert_eq!(
            fs::read_to_string(&harness.invocations_file).unwrap().trim(),
            "new dry-activate"
        );
        assert_eq!(fs::read_link(&paths.current_system_link).unwrap(), harness.prev_sys);
        assert_eq!(fs::read_link(&paths.system_profile).unwrap(), harness.prev_sys);
        assert!(!Path::new(&paths.lock_path).exists());
        assert!(!Path::new(&paths.confirmed).exists());
        assert!(!harness.watchdog_active_flag.exists());

        let quiet_harness = ShellHarness::new(
            "exit 0",
            "echo 'would activate the configuration...' >&2; exit 0",
        );
        let quiet_tx_id = sanitize_tx_id("run-e2e-dry-quiet");
        let quiet_ssh =
            SshClient::with_sh_script(quiet_harness.write_fake_ssh(""), Some(tx.clone())).unwrap();
        let quiet_req =
            sample_request("dry-02", &quiet_harness.new_sys, ApplyAction::DryRun, false);
        tx.emit(PlutoEvent::HostDiscovered {
            host: quiet_req.host_name.clone(),
            wave: 1,
            arch: "x86_64-linux".to_string(),
            build_on_target: false,
        });
        activate_host_with_env(&quiet_ssh, &quiet_req, &tx, quiet_harness.env(&quiet_tx_id))
            .await
            .unwrap();

        drop(quiet_ssh);
        drop(ssh);
        drop(tx);
        let events = drain_events(&mut rx).await;
        let mut state = AppState::default();
        for env in &events {
            state.apply(env);
        }
        let summary = format_apply_summary(&state, true);
        assert!(summary.contains("✓ dry-01  dry-run"));
        assert!(summary.contains("would restart the following units: nginx.service"));
        assert!(!summary.contains("would activate the configuration..."));
        assert!(summary.contains("✓ dry-02  dry-run (no unit changes)"));
    }

    #[tokio::test]
    async fn e2e_dry_run_failure_emits_failed_phase_without_lock_or_rollback() {
        let harness = ShellHarness::new(
            "printf 'prev %s\\n' \"$*\" >> \"$INV_FILE\"; exit 0",
            "echo 'error: invalid unit file' >&2; exit 2",
        );
        let tx_id = sanitize_tx_id("run-e2e-dry-02");
        let paths = harness.paths(&tx_id);
        let ssh_script = harness.write_fake_ssh("");

        let (tx, mut rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("dry-02", &harness.new_sys, ApplyAction::DryRun, false);

        let err = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("dry-activate exited with 2"));
        assert!(err.to_string().contains("invalid unit file"));
        assert_eq!(harness.invocation_count(), 0);
        assert!(!Path::new(&paths.lock_path).exists());
        assert!(!harness.watchdog_active_flag.exists());

        drop(ssh);
        drop(tx);
        let events = drain_events(&mut rx).await;
        assert!(events.iter().any(|e| matches!(
            &e.event,
            PlutoEvent::HostPhase {
                host,
                phase: HostPhase::Failed,
                detail: Some(d),
            } if host == "dry-02" && d.contains("dry-activate exited with 2")
        )));
    }

    #[tokio::test]
    async fn e2e_apply_test_activates_without_updating_profile() {
        let harness = ShellHarness::new(
            "printf 'prev %s\\n' \"$*\" >> \"$INV_FILE\"; exit 0",
            "printf 'new %s\\n' \"$*\" >> \"$INV_FILE\"; ln -sfn \"$NEW_SYS\" \"$CUR_LINK\"; exit 0",
        );
        let tx_id = sanitize_tx_id("run-e2e-test-01");
        let paths = harness.paths(&tx_id);
        let ssh_script = harness.write_fake_ssh("");

        let (tx, mut rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("test-01", &harness.new_sys, ApplyAction::Test, false);

        let outcome = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap();
        assert_eq!(outcome.status, ActivateStatus::Committed);
        assert_eq!(
            fs::read_to_string(&harness.invocations_file).unwrap().trim(),
            "new test"
        );
        assert_eq!(fs::read_link(&paths.current_system_link).unwrap(), harness.new_sys);
        assert_eq!(fs::read_link(&paths.system_profile).unwrap(), harness.prev_sys);
        assert!(!Path::new(&paths.confirmed).exists());
        assert!(!Path::new(&paths.lock_path).exists());

        drop(ssh);
        drop(tx);
        let events = drain_events(&mut rx).await;
        assert!(events.iter().any(|e| matches!(
            &e.event,
            PlutoEvent::HostPhase {
                host,
                phase: HostPhase::Done,
                detail: Some(d),
            } if host == "test-01" && d == "test active"
        )));
    }

    #[tokio::test]
    async fn e2e_no_rollback_switch_sets_profile_before_activating() {
        let dir_guard = TempDir::new().unwrap();
        let seen_profile = dir_guard.path().join("seen-profile");
        let harness = ShellHarness::new(
            "exit 0",
            &format!(
                concat!(
                    "readlink -f \"$(dirname \"$CUR_LINK\")/system-profile\" > {seen}\n",
                    "ln -sfn \"$NEW_SYS\" \"$CUR_LINK\"\n",
                    "exit 0\n",
                ),
                seen = shell_quote(seen_profile.to_str().unwrap()),
            ),
        );
        let tx_id = sanitize_tx_id("run-e2e-norb-switch");
        let paths = harness.paths(&tx_id);
        let ssh_script = harness.write_fake_ssh("");

        let (tx, _rx) = EventBus::channel();
        let ssh = SshClient::with_sh_script(ssh_script, Some(tx.clone())).unwrap();
        let req = sample_request("norb-01", &harness.new_sys, ApplyAction::Switch, true);

        let outcome = activate_host_with_env(&ssh, &req, &tx, harness.env(&tx_id))
            .await
            .unwrap();
        assert_eq!(outcome.status, ActivateStatus::Committed);
        assert_eq!(
            fs::read_to_string(&seen_profile).unwrap().trim(),
            harness.new_sys.to_str().unwrap()
        );
        assert_eq!(fs::read_link(&paths.current_system_link).unwrap(), harness.new_sys);
        assert_eq!(fs::read_link(&paths.system_profile).unwrap(), harness.new_sys);
        assert!(!Path::new(&paths.lock_path).exists());
    }
}
