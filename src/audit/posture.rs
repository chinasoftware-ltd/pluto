use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use snafu::ResultExt;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::audit::{AuditFinding, AuditReport, FindingCategory, Severity, SuppressionPolicy};
use crate::config::NodeMeta;
use crate::error::audit::{ParseJsonSnafu, ReadFileSnafu};
use crate::error::{AuditError, EvalError};
use crate::eval::{EvaluatedHost, NixEvaluator};
use crate::ops::status::{build_status_probe_cmd, parse_status_probe};
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget};

/// Security-relevant NixOS configuration values evaluated for one host.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HostPostureFacts {
    pub firewall_enable: bool,
    pub ssh_enable: bool,
    pub ssh_permit_root_login: Option<serde_json::Value>,
    pub ssh_password_auth: Option<serde_json::Value>,
    pub ssh_permit_empty_passwords: Option<serde_json::Value>,
    pub ssh_kbd_interactive: Option<serde_json::Value>,
    pub permitted_insecure_packages: Vec<String>,
    pub plaintext_password_users: Vec<String>,
    pub magic_rollback_enable: bool,
    pub ssh_opts: Vec<String>,
}

/// Evaluates security posture facts for `hosts` in a single Nix pass.
pub async fn load_host_posture(
    evaluator: &NixEvaluator,
    flake_ref: &str,
    hosts: &[String],
) -> Result<BTreeMap<String, HostPostureFacts>, EvalError> {
    if hosts.is_empty() {
        return Ok(BTreeMap::new());
    }

    let attr = format!("{flake_ref}#deployHive.nixosConfigurations");
    let expr = build_posture_eval_expr(hosts)?;
    let stdout = evaluator.eval_apply(&attr, &expr).await?;
    serde_json::from_str(&stdout).map_err(|source| EvalError::ParseJson {
        context: format!("{attr} (posture)"),
        source,
    })
}

/// Builds a `--apply` Nix expression extracting security posture fields for `hosts`.
pub fn build_posture_eval_expr(hosts: &[String]) -> Result<String, EvalError> {
    let mut entries = Vec::with_capacity(hosts.len());
    for host in hosts {
        let quoted = serde_json::to_string(host).map_err(|source| EvalError::ParseJson {
            context: "host name serialization".to_string(),
            source,
        })?;
        entries.push(format!("{quoted} = null;"));
    }

    Ok(format!(
        "cfgs: let \
         selected = builtins.intersectAttrs {{ {} }} cfgs; \
         extract = cfg: let \
           c = cfg.config; \
           openssh = c.services.openssh or {{ }}; \
           sshSettings = openssh.settings or {{ }}; \
           users = c.users.users or {{ }}; \
           plaintextUsers = builtins.filter (u: let d = users.${{u}}; in (d.password or null) != null || (d.initialPassword or null) != null) (builtins.attrNames users); \
           insecure = (c.nixpkgs.config or {{ }}).permittedInsecurePackages or [ ]; \
           dep = c.deployment or {{ }}; \
         in {{ \
           firewallEnable = (c.networking.firewall or {{ }}).enable or false; \
           sshEnable = openssh.enable or false; \
           sshPermitRootLogin = sshSettings.PermitRootLogin or null; \
           sshPasswordAuth = sshSettings.PasswordAuthentication or null; \
           sshPermitEmptyPasswords = sshSettings.PermitEmptyPasswords or null; \
           sshKbdInteractive = sshSettings.KbdInteractiveAuthentication or null; \
           permittedInsecurePackages = builtins.map toString insecure; \
           plaintextPasswordUsers = plaintextUsers; \
           magicRollbackEnable = (dep.magicRollback or {{ }}).enable or true; \
           sshOpts = dep.sshOpts or [ ]; \
         }}; \
         in builtins.mapAttrs (_: extract) selected",
        entries.join(" ")
    ))
}

/// Evaluates built-in NixOS posture invariants for one host and appends unsuppressed findings.
pub fn check_host_posture(
    host_key: &str,
    display_target: &str,
    facts: &HostPostureFacts,
    policy: &SuppressionPolicy,
    report: &mut AuditReport,
) {
    let mut emit = |id: &str, severity: Severity, title: String, detail: Option<String>, fix: &str| {
        if policy.is_suppressed(id, Some(host_key)) {
            report.suppressed_count += 1;
            return;
        }
        report.add_or_merge(AuditFinding {
            id: id.to_string(),
            severity,
            category: FindingCategory::Posture,
            title,
            detail,
            remediation: Some(fix.to_string()),
            targets: vec![display_target.to_string()],
        });
    };

    if !facts.firewall_enable {
        emit(
            "firewall-disabled",
            Severity::High,
            "Firewall is disabled".to_string(),
            None,
            "Set networking.firewall.enable = true",
        );
    }

    if facts.ssh_enable {
        if is_ssh_yes(facts.ssh_permit_empty_passwords.as_ref()) {
            emit(
                "ssh-empty-passwords",
                Severity::Critical,
                "SSH allows empty passwords".to_string(),
                None,
                "Set services.openssh.settings.PermitEmptyPasswords = false",
            );
        }
        if is_ssh_yes(facts.ssh_password_auth.as_ref()) {
            emit(
                "ssh-password-auth",
                Severity::High,
                "SSH password authentication is enabled".to_string(),
                None,
                "Set services.openssh.settings.PasswordAuthentication = false",
            );
        }
        if is_ssh_yes(facts.ssh_permit_root_login.as_ref()) {
            emit(
                "ssh-root-password-login",
                Severity::High,
                "SSH allows root password login (PermitRootLogin = yes)".to_string(),
                None,
                "Set services.openssh.settings.PermitRootLogin = \"prohibit-password\" or \"no\"",
            );
        }
        if is_ssh_yes(facts.ssh_kbd_interactive.as_ref()) {
            emit(
                "ssh-kbd-interactive",
                Severity::Medium,
                "SSH keyboard-interactive authentication is enabled".to_string(),
                None,
                "Set services.openssh.settings.KbdInteractiveAuthentication = false",
            );
        }
    }

    for pkg in &facts.permitted_insecure_packages {
        emit(
            "insecure-packages",
            Severity::High,
            format!("Insecure package explicitly allowed: {pkg}"),
            None,
            "Upgrade or remove the package from nixpkgs.config.permittedInsecurePackages",
        );
    }

    if !facts.plaintext_password_users.is_empty() {
        let mut users = facts.plaintext_password_users.clone();
        users.sort();
        emit(
            "plaintext-user-password",
            Severity::Critical,
            format!(
                "Plaintext password in Nix store for user(s): {}",
                users.join(", ")
            ),
            None,
            "Use hashedPasswordFile or a secrets manager instead of password/initialPassword",
        );
    }

    if facts
        .ssh_opts
        .iter()
        .any(|o| o.eq_ignore_ascii_case("StrictHostKeyChecking=no"))
    {
        emit(
            "ssh-host-key-check-disabled",
            Severity::Medium,
            "SSH host key verification is disabled in deployment.sshOpts".to_string(),
            None,
            "Remove StrictHostKeyChecking=no or use StrictHostKeyChecking=accept-new",
        );
    }

    if !facts.magic_rollback_enable {
        emit(
            "magic-rollback-disabled",
            Severity::Low,
            "Magic rollback is disabled".to_string(),
            None,
            "Set deployment.magicRollback.enable = true",
        );
    }
}

fn is_ssh_yes(val: Option<&serde_json::Value>) -> bool {
    match val {
        Some(serde_json::Value::Bool(true)) => true,
        Some(serde_json::Value::String(s)) => s.eq_ignore_ascii_case("yes"),
        _ => false,
    }
}

#[derive(Debug, Deserialize)]
struct FlakeLockFile {
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    nodes: BTreeMap<String, FlakeLockNode>,
}

#[derive(Debug, Deserialize)]
struct FlakeLockNode {
    #[serde(default)]
    inputs: BTreeMap<String, serde_json::Value>,
    locked: Option<FlakeLockedInfo>,
    original: Option<FlakeOriginalInfo>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FlakeLockedInfo {
    last_modified: Option<i64>,
    repo: Option<String>,
    rev: Option<String>,
    nar_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FlakeOriginalInfo {
    repo: Option<String>,
}

/// Parameters for checking `flake.lock` input freshness.
pub struct LockCheckParams<'a> {
    pub hive_label: &'a str,
    pub max_age_days: u64,
    pub now: DateTime<Utc>,
}

/// Direct `nixpkgs` inputs discovered in `flake.lock` and those exceeding the age limit.
#[derive(Debug, Default)]
pub struct LockCheckOutcome {
    pub direct_nixpkgs_inputs: Vec<String>,
    pub stale_inputs: Vec<String>,
}

/// Resolves `flake_ref` to a local flake directory when a local `flake.lock` exists.
pub fn local_flake_dir(flake_ref: &str) -> Option<&Path> {
    let raw = flake_ref.strip_prefix("path:").unwrap_or(flake_ref);
    let dir = Path::new(raw);
    dir.join("flake.lock").exists().then_some(dir)
}

/// Locked revision and timestamp snapshot for one direct flake input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedInputState {
    pub rev: Option<String>,
    pub last_modified: Option<i64>,
}

/// Reads the current locked revision and timestamp for each direct input in a local `flake.lock`.
pub fn read_locked_input_states(
    flake_ref: &str,
    inputs: &[String],
) -> Result<BTreeMap<String, LockedInputState>, AuditError> {
    let Some(dir) = local_flake_dir(flake_ref) else {
        return Ok(BTreeMap::new());
    };
    let lock_path = dir.join("flake.lock");
    let raw = std::fs::read_to_string(&lock_path).context(ReadFileSnafu {
        path: lock_path.clone(),
    })?;
    let lock: FlakeLockFile = serde_json::from_str(&raw).context(ParseJsonSnafu {
        context: "flake.lock".to_string(),
    })?;
    let root_key = lock.root.as_deref().unwrap_or("root");
    let Some(root_node) = lock.nodes.get(root_key) else {
        return Ok(BTreeMap::new());
    };

    let mut states = BTreeMap::new();
    for input_name in inputs {
        let Some(node_key) = root_node
            .inputs
            .get(input_name)
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let Some(locked) = lock.nodes.get(node_key).and_then(|n| n.locked.as_ref()) else {
            continue;
        };
        let rev = locked.rev.clone().or_else(|| locked.nar_hash.clone());
        states.insert(
            input_name.clone(),
            LockedInputState {
                rev,
                last_modified: locked.last_modified,
            },
        );
    }
    Ok(states)
}

/// Checks direct `nixpkgs` inputs in `flake.lock` against `params.max_age_days`.
pub fn check_flake_lock(
    flake_ref: &str,
    params: &LockCheckParams<'_>,
    policy: &SuppressionPolicy,
    report: &mut AuditReport,
) -> Result<LockCheckOutcome, AuditError> {
    let Some(dir) = local_flake_dir(flake_ref) else {
        return Ok(LockCheckOutcome::default());
    };
    let lock_path = dir.join("flake.lock");
    let raw = std::fs::read_to_string(&lock_path).context(ReadFileSnafu {
        path: lock_path.clone(),
    })?;
    check_flake_lock_str(&raw, params, policy, report)
}

/// Parses `flake.lock` JSON and flags direct `nixpkgs` inputs older than `params.max_age_days`.
pub fn check_flake_lock_str(
    raw_json: &str,
    params: &LockCheckParams<'_>,
    policy: &SuppressionPolicy,
    report: &mut AuditReport,
) -> Result<LockCheckOutcome, AuditError> {
    let lock: FlakeLockFile = serde_json::from_str(raw_json).context(ParseJsonSnafu {
        context: "flake.lock".to_string(),
    })?;

    let mut outcome = LockCheckOutcome::default();
    let root_key = lock.root.as_deref().unwrap_or("root");
    let Some(root_node) = lock.nodes.get(root_key) else {
        return Ok(outcome);
    };

    for (input_name, target) in &root_node.inputs {
        let Some(node_key) = target.as_str() else {
            continue;
        };
        let Some(node) = lock.nodes.get(node_key) else {
            continue;
        };
        if !is_nixpkgs_input(input_name, node) {
            continue;
        }
        outcome.direct_nixpkgs_inputs.push(input_name.clone());

        if params.max_age_days == 0 {
            continue;
        }
        let Some(last_mod) = node.locked.as_ref().and_then(|l| l.last_modified) else {
            continue;
        };
        let age_secs = params.now.timestamp().saturating_sub(last_mod).max(0) as u64;
        let age_days = age_secs / 86_400;
        if age_days <= params.max_age_days {
            continue;
        }
        if policy.is_suppressed("stale-flake-lock", None) {
            report.suppressed_count += 1;
            continue;
        }

        outcome.stale_inputs.push(input_name.clone());
        let severity = if age_days > params.max_age_days.saturating_mul(2) {
            Severity::High
        } else {
            Severity::Medium
        };

        report.add_or_merge(AuditFinding {
            id: "stale-flake-lock".to_string(),
            severity,
            category: FindingCategory::Lock,
            title: format!(
                "Flake input '{input_name}' is {age_days} days old (limit: {}d)",
                params.max_age_days
            ),
            detail: None,
            remediation: Some(format!("Run 'nix flake update {input_name}' and deploy")),
            targets: vec![params.hive_label.to_string()],
        });
    }

    Ok(outcome)
}

fn is_nixpkgs_input(input_name: &str, node: &FlakeLockNode) -> bool {
    input_name == "nixpkgs"
        || input_name.starts_with("nixpkgs-")
        || input_name.starts_with("nixpkgs_")
        || node
            .locked
            .as_ref()
            .and_then(|l| l.repo.as_deref())
            .is_some_and(|r| r.eq_ignore_ascii_case("nixpkgs"))
        || node
            .original
            .as_ref()
            .and_then(|o| o.repo.as_deref())
            .is_some_and(|r| r.eq_ignore_ascii_case("nixpkgs"))
}

/// Parameters controlling live SSH drift probing for one hive.
pub struct LiveDriftParams<'a> {
    pub hive_prefix: Option<&'a str>,
    pub selected: &'a [(&'a str, &'a NodeMeta)],
    pub evaluated_jobs: &'a BTreeMap<String, EvaluatedHost>,
    pub max_generation_age_days: u64,
    pub concurrency: usize,
}

/// Probes live targets over SSH for kernel reboots, config drift, stale generations, and failed units.
pub async fn check_live_drift(
    ssh: &Arc<SshClient>,
    params: &LiveDriftParams<'_>,
    policy: &SuppressionPolicy,
    report: &mut AuditReport,
) {
    let sem = Arc::new(Semaphore::new(params.concurrency.max(1)));
    let mut tasks = JoinSet::new();

    for &(name, meta) in params.selected {
        let ssh = Arc::clone(ssh);
        let sem = Arc::clone(&sem);
        let host_key = name.to_string();
        let display = match params.hive_prefix {
            Some(prefix) => format!("{prefix}/{name}"),
            None => name.to_string(),
        };
        let target = SshTarget::from_node(name, meta);
        let desired_out = params
            .evaluated_jobs
            .get(name)
            .map(|j| j.out_path.clone());

        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            let opts = SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(20)),
                stream_logs: false,
                privileged: false,
            };
            let res = ssh.run(&target, build_status_probe_cmd(), opts).await;
            (host_key, display, desired_out, res)
        });
    }

    let now = Utc::now();
    while let Some(joined) = tasks.join_next().await {
        let Ok((host_key, display, desired_out, res)) = joined else {
            continue;
        };
        match res {
            Ok(out) if out.exit_code == 0 => {
                let status = parse_status_probe(&out.stdout, out.elapsed_ms, now);
                let host_ctx = LiveStatusContext {
                    host_key: &host_key,
                    display: &display,
                    desired_out: desired_out.as_deref(),
                    max_gen_days: params.max_generation_age_days,
                };
                record_live_status_findings(&host_ctx, &status, policy, report);
            }
            Ok(out) => {
                emit_unreachable(&host_key, &display, out.stderr.trim(), policy, report);
            }
            Err(err) => {
                emit_unreachable(&host_key, &display, &err.to_string(), policy, report);
            }
        }
    }
}

fn emit_unreachable(
    host_key: &str,
    display: &str,
    reason: &str,
    policy: &SuppressionPolicy,
    report: &mut AuditReport,
) {
    if policy.is_suppressed("host-unreachable", Some(host_key)) {
        report.suppressed_count += 1;
        return;
    }
    report.add_or_merge(AuditFinding {
        id: "host-unreachable".to_string(),
        severity: Severity::High,
        category: FindingCategory::Drift,
        title: "Host unreachable during live audit".to_string(),
        detail: (!reason.is_empty()).then(|| reason.to_string()),
        remediation: None,
        targets: vec![display.to_string()],
    });
}

struct LiveStatusContext<'a> {
    host_key: &'a str,
    display: &'a str,
    desired_out: Option<&'a str>,
    max_gen_days: u64,
}

fn record_live_status_findings(
    ctx: &LiveStatusContext<'_>,
    status: &crate::events::HostStatusReport,
    policy: &SuppressionPolicy,
    report: &mut AuditReport,
) {
    if status.reboot_required == Some(true) {
        if policy.is_suppressed("reboot-required", Some(ctx.host_key)) {
            report.suppressed_count += 1;
        } else {
            report.add_or_merge(AuditFinding {
                id: "reboot-required".to_string(),
                severity: Severity::High,
                category: FindingCategory::Drift,
                title: "Running kernel or initrd differs from activated system".to_string(),
                detail: None,
                remediation: Some("Reboot the host to apply the updated kernel".to_string()),
                targets: vec![ctx.display.to_string()],
            });
        }
    }

    if let (Some(desired), Some(current)) = (ctx.desired_out, status.current_system.as_deref())
        && current != desired
    {
        if policy.is_suppressed("config-drift", Some(ctx.host_key)) {
            report.suppressed_count += 1;
        } else {
            report.add_or_merge(AuditFinding {
                id: "config-drift".to_string(),
                severity: Severity::Medium,
                category: FindingCategory::Drift,
                title: "Running system differs from evaluated flake configuration".to_string(),
                detail: None,
                remediation: Some("Run 'pluto diff' and 'pluto apply' to converge".to_string()),
                targets: vec![ctx.display.to_string()],
            });
        }
    }

    if ctx.max_gen_days > 0
        && let Some(age_secs) = status.generation_age_secs
        && age_secs / 86_400 > ctx.max_gen_days
    {
        let age_days = age_secs / 86_400;
        if policy.is_suppressed("stale-generation", Some(ctx.host_key)) {
            report.suppressed_count += 1;
        } else {
            report.add_or_merge(AuditFinding {
                id: "stale-generation".to_string(),
                severity: Severity::Medium,
                category: FindingCategory::Drift,
                title: format!(
                    "Active generation is {age_days} days old (limit: {}d)",
                    ctx.max_gen_days
                ),
                detail: None,
                remediation: Some("Update and deploy a newer system generation".to_string()),
                targets: vec![ctx.display.to_string()],
            });
        }
    }

    if !status.failed_units.is_empty() {
        if policy.is_suppressed("failed-systemd-units", Some(ctx.host_key)) {
            report.suppressed_count += 1;
        } else {
            report.add_or_merge(AuditFinding {
                id: "failed-systemd-units".to_string(),
                severity: Severity::Medium,
                category: FindingCategory::Drift,
                title: format!("Failed systemd units: {}", status.failed_units.join(", ")),
                detail: None,
                remediation: Some("Inspect failing services with systemctl status".to_string()),
                targets: vec![ctx.display.to_string()],
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuditHiveConfig;
    use chrono::NaiveDate;
    use serde_json::json;

    #[test]
    fn flags_insecure_posture_invariants_and_respects_suppressions() {
        let facts = HostPostureFacts {
            firewall_enable: false,
            ssh_enable: true,
            ssh_permit_root_login: Some(json!("yes")),
            ssh_password_auth: Some(json!(true)),
            ssh_permit_empty_passwords: Some(json!("yes")),
            ssh_kbd_interactive: Some(json!(false)),
            permitted_insecure_packages: vec!["openssl-1.1.1w".into()],
            plaintext_password_users: vec!["admin".into()],
            magic_rollback_enable: false,
            ssh_opts: vec!["-o".into(), "StrictHostKeyChecking=no".into()],
        };
        let policy = SuppressionPolicy::from_config(
            &AuditHiveConfig::default(),
            &BTreeMap::new(),
            NaiveDate::from_ymd_opt(2026, 6, 1).unwrap(),
        )
        .unwrap();
        let mut report = AuditReport::default();

        check_host_posture("web-01", "web-01", &facts, &policy, &mut report);
        let ids: Vec<&str> = report.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"firewall-disabled"));
        assert!(ids.contains(&"ssh-empty-passwords"));
        assert!(ids.contains(&"ssh-password-auth"));
        assert!(ids.contains(&"ssh-root-password-login"));
        assert!(ids.contains(&"insecure-packages"));
        assert!(ids.contains(&"plaintext-user-password"));
        assert!(ids.contains(&"ssh-host-key-check-disabled"));
        assert!(ids.contains(&"magic-rollback-disabled"));
        assert!(!ids.contains(&"ssh-kbd-interactive"));
    }

    #[test]
    fn flags_only_direct_stale_nixpkgs_inputs_and_ignores_subdependencies() {
        let now = DateTime::from_timestamp(1_780_000_000, 0).unwrap();
        let very_old = now.timestamp() - (75 * 86_400);
        let moderately_old = now.timestamp() - (45 * 86_400);
        let fresh = now.timestamp() - (5 * 86_400);
        let ancient = now.timestamp() - (400 * 86_400);
        let lock = format!(
            r#"{{
                "root": "root",
                "nodes": {{
                    "root": {{
                        "inputs": {{
                            "nixpkgs": "nixpkgs",
                            "nixpkgs-stable": "nixpkgs-stable",
                            "nixpkgs-fresh": "nixpkgs-fresh",
                            "flake-utils": "flake-utils",
                            "helper": "helper"
                        }}
                    }},
                    "nixpkgs": {{ "locked": {{ "lastModified": {very_old}, "repo": "nixpkgs" }} }},
                    "nixpkgs-stable": {{ "locked": {{ "lastModified": {moderately_old}, "repo": "nixpkgs" }} }},
                    "nixpkgs-fresh": {{ "locked": {{ "lastModified": {fresh}, "repo": "nixpkgs" }} }},
                    "flake-utils": {{ "locked": {{ "lastModified": {ancient}, "repo": "flake-utils" }} }},
                    "helper": {{
                        "inputs": {{ "nixpkgs": "nixpkgs_2" }},
                        "locked": {{ "lastModified": {fresh}, "repo": "helper" }}
                    }},
                    "nixpkgs_2": {{ "locked": {{ "lastModified": {ancient}, "repo": "nixpkgs" }} }}
                }}
            }}"#
        );
        let policy = SuppressionPolicy::from_config(
            &AuditHiveConfig::default(),
            &BTreeMap::new(),
            NaiveDate::from_ymd_opt(2026, 6, 1).unwrap(),
        )
        .unwrap();
        let mut report = AuditReport::default();

        let params = LockCheckParams {
            hive_label: "prod",
            max_age_days: 30,
            now,
        };
        check_flake_lock_str(&lock, &params, &policy, &mut report).unwrap();
        assert_eq!(report.findings.len(), 2);

        let main = report
            .findings
            .iter()
            .find(|f| f.title.contains("'nixpkgs'"))
            .unwrap();
        assert_eq!(main.severity, Severity::High);
        assert_eq!(
            main.remediation.as_deref(),
            Some("Run 'nix flake update nixpkgs' and deploy")
        );

        let stable = report
            .findings
            .iter()
            .find(|f| f.title.contains("'nixpkgs-stable'"))
            .unwrap();
        assert_eq!(stable.severity, Severity::Medium);
        assert_eq!(
            stable.remediation.as_deref(),
            Some("Run 'nix flake update nixpkgs-stable' and deploy")
        );
    }
}
