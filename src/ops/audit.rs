use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use chrono::Utc;
use snafu::ResultExt;
use tokio::process::Command;

use crate::audit::cve::{
    DrvInventoryParams, FleetInventory, GrypeIngestOpts, LiveInventoryParams, PackageKey,
    build_cyclonedx_sbom, collect_drv_inventory, collect_live_inventory, ingest_grype_json,
    run_grype_on_sbom, write_sbom_file,
};
use crate::audit::drv::DrvWalker;
use crate::audit::posture::{
    LiveDriftParams, LockCheckParams, check_flake_lock, check_host_posture, check_live_drift,
    load_host_posture, local_flake_dir, read_locked_input_states,
};
use crate::audit::{AppliedFix, AuditReport, SuppressionPolicy};
use crate::cli::{AuditArgs, OutputMode, TargetArgs};
use crate::config::UserConfig;
use crate::error::audit::SpawnSnafu;
use crate::error::{AuditError, OpsError, PlutoError, SerializeJsonSnafu};
use crate::eval::{EvalOptions, EvaluatedHost, NixEvaluator};
use crate::selector::HostSelector;
use crate::ssh::SshClient;

struct HiveTarget {
    prefix: Option<String>,
    flake_ref: String,
}

struct AuditSession<'a> {
    user_config: &'a UserConfig,
    args: &'a AuditArgs,
    evaluator: NixEvaluator,
    selector: HostSelector,
    ssh: Option<Arc<SshClient>>,
}

struct HiveFixInfo {
    hive_label: String,
    direct_nixpkgs_inputs: Vec<String>,
    stale_inputs: Vec<String>,
}

#[derive(Default)]
struct AuditAccumulator {
    report: AuditReport,
    inventory: FleetInventory,
    patch_index: BTreeMap<PackageKey, BTreeSet<String>>,
    drv_walker: DrvWalker,
    hives_info: Vec<HiveFixInfo>,
}

struct AuditPassResult {
    report: AuditReport,
    hives_info: Vec<HiveFixInfo>,
    fixable_cve_hives: BTreeSet<usize>,
}

/// Runs `pluto audit` across one hive or all configured hives.
pub async fn run_audit(
    target: &TargetArgs,
    user_config: &UserConfig,
    flake_ref: Option<&str>,
    args: &AuditArgs,
) -> Result<(), PlutoError> {
    let hives = resolve_audit_hives(user_config, flake_ref, args.all_hives)?;
    let selector = HostSelector::parse(&target.on, &target.wave)?;
    let evaluator = NixEvaluator::from_target(target);
    let ssh = if args.live {
        Some(Arc::new(SshClient::new(
            user_config.ssh.max_concurrent_auth,
            None,
        )?))
    } else {
        None
    };

    let session = AuditSession {
        user_config,
        args,
        evaluator,
        selector,
        ssh,
    };

    let mut pass = execute_audit_pass(&session, &hives).await?;
    if args.fix {
        let applied = apply_audit_fixes(&hives, &pass).await?;
        let any_changed = applied.iter().any(|f| f.changed);
        if any_changed {
            pass = execute_audit_pass(&session, &hives).await?;
        }
        pass.report.fixes_applied = applied;
    }

    pass.report.finalize();
    if let Some(min) = args.min_severity {
        pass.report.filter_min_severity(min);
    }
    render_audit_report(&pass.report, target)?;

    if let Some(threshold) = args.fail_on {
        let exceeded = pass.report.count_at_or_above(threshold);
        if exceeded > 0 {
            return Err(PlutoError::AuditFindings { count: exceeded });
        }
    }

    Ok(())
}

async fn execute_audit_pass(
    session: &AuditSession<'_>,
    hives: &[HiveTarget],
) -> Result<AuditPassResult, PlutoError> {
    let mut acc = AuditAccumulator::default();
    let mut policies = Vec::with_capacity(hives.len());

    for (hive_index, hive) in hives.iter().enumerate() {
        let policy = audit_single_hive(session, hive_index, hive, &mut acc).await?;
        policies.push(policy);
    }

    let fixable_cve_hives = finalize_sbom_and_cves(session, &policies, &mut acc).await?;
    Ok(AuditPassResult {
        report: acc.report,
        hives_info: acc.hives_info,
        fixable_cve_hives,
    })
}

async fn finalize_sbom_and_cves(
    session: &AuditSession<'_>,
    policies: &[SuppressionPolicy],
    acc: &mut AuditAccumulator,
) -> Result<BTreeSet<usize>, PlutoError> {
    if !session.args.cve && session.args.export_sbom.is_none() {
        return Ok(BTreeSet::new());
    }
    if session.args.live && !acc.patch_index.is_empty() {
        acc.inventory.apply_patch_index(&acc.patch_index);
    }
    acc.report.packages_scanned = acc.inventory.packages.len();
    let sbom_json = build_cyclonedx_sbom(&acc.inventory)?;
    if let Some(sbom_path) = &session.args.export_sbom {
        write_sbom_file(sbom_path, &sbom_json)?;
    }
    if session.args.cve {
        acc.report.cve_scanned = true;
        if !acc.inventory.packages.is_empty() {
            let grype_json = run_grype_on_sbom(&sbom_json).await?;
            let ingest_opts = GrypeIngestOpts {
                only_fixed: session.args.only_fixed,
                min_severity: session.args.min_severity,
            };
            let fixable = ingest_grype_json(
                &grype_json,
                &acc.inventory,
                policies,
                ingest_opts,
                &mut acc.report,
            )?;
            return Ok(fixable);
        }
    }
    Ok(BTreeSet::new())
}

struct PlannedFlakeUpdate {
    hive_label: String,
    flake_ref: String,
    inputs: Vec<String>,
}

fn plan_flake_updates(hives: &[HiveTarget], pass: &AuditPassResult) -> Vec<PlannedFlakeUpdate> {
    let mut updates = Vec::new();
    for (idx, hive) in hives.iter().enumerate() {
        if local_flake_dir(&hive.flake_ref).is_none() {
            continue;
        }
        let Some(info) = pass.hives_info.get(idx) else {
            continue;
        };
        let mut inputs: BTreeSet<String> = info.stale_inputs.iter().cloned().collect();
        if pass.fixable_cve_hives.contains(&idx) {
            inputs.extend(info.direct_nixpkgs_inputs.iter().cloned());
        }
        if !inputs.is_empty() {
            updates.push(PlannedFlakeUpdate {
                hive_label: info.hive_label.clone(),
                flake_ref: hive.flake_ref.clone(),
                inputs: inputs.into_iter().collect(),
            });
        }
    }
    updates
}

async fn apply_audit_fixes(
    hives: &[HiveTarget],
    pass: &AuditPassResult,
) -> Result<Vec<AppliedFix>, PlutoError> {
    let planned = plan_flake_updates(hives, pass);
    let mut applied = Vec::new();

    for item in planned {
        let Some(dir) = local_flake_dir(&item.flake_ref) else {
            continue;
        };
        let before = read_locked_input_states(&item.flake_ref, &item.inputs)?;
        run_nix_flake_update(dir, &item.inputs).await?;
        let after = read_locked_input_states(&item.flake_ref, &item.inputs)?;

        for input in &item.inputs {
            let old_state = before.get(input);
            let new_state = after.get(input);
            let changed = old_state != new_state;
            let old_rev = old_state.and_then(|s| s.rev.as_deref());
            let new_rev = new_state.and_then(|s| s.rev.as_deref());
            let detail = match (old_rev, new_rev) {
                (Some(old), Some(new)) if old != new => format!(
                    "updated flake input '{input}' ({} -> {})",
                    short_rev(old),
                    short_rev(new)
                ),
                (_, Some(cur)) if changed => {
                    format!("refreshed flake input '{input}' ({})", short_rev(cur))
                }
                (_, Some(cur)) => format!(
                    "flake input '{input}' already at latest revision ({})",
                    short_rev(cur)
                ),
                _ => format!("updated flake input '{input}'"),
            };
            applied.push(AppliedFix {
                hive: item.hive_label.clone(),
                input: input.clone(),
                changed,
                detail,
            });
        }
    }

    Ok(applied)
}

async fn run_nix_flake_update(flake_dir: &Path, inputs: &[String]) -> Result<(), AuditError> {
    let mut cmd = Command::new("nix");
    cmd.args(["flake", "update"]);
    for input in inputs {
        cmd.arg(input);
    }
    cmd.arg("--flake").arg(flake_dir);
    let output = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context(SpawnSnafu {
            program: "nix".to_string(),
        })?;
    if !output.status.success() {
        return Err(AuditError::CommandFailed {
            program: "nix flake update".to_string(),
            code: output.status.code().unwrap_or(1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}

fn short_rev(rev: &str) -> &str {
    if rev.len() > 7 {
        &rev[..7]
    } else {
        rev
    }
}

fn resolve_audit_hives(
    user_config: &UserConfig,
    flake_ref: Option<&str>,
    all_hives: bool,
) -> Result<Vec<HiveTarget>, PlutoError> {
    if !all_hives {
        return Ok(vec![HiveTarget {
            prefix: None,
            flake_ref: flake_ref.unwrap_or(".").to_string(),
        }]);
    }
    if user_config.hives.is_empty() {
        return Err(OpsError::NoHivesConfigured.into());
    }

    let mut out = Vec::with_capacity(user_config.hives.len());
    for alias in user_config.hives.keys() {
        let resolved = user_config.resolve_hive(Some(alias))?;
        out.push(HiveTarget {
            prefix: Some(alias.clone()),
            flake_ref: resolved.flake_ref,
        });
    }
    Ok(out)
}

async fn audit_single_hive(
    session: &AuditSession<'_>,
    hive_index: usize,
    hive: &HiveTarget,
    acc: &mut AuditAccumulator,
) -> Result<SuppressionPolicy, PlutoError> {
    let now = Utc::now();
    let hive_meta = session.evaluator.load_hive_meta(&hive.flake_ref).await?;
    let (_, node_meta) = session
        .evaluator
        .load_node_meta_for_selector(&hive.flake_ref, &session.selector)
        .await?;
    let selected = session.selector.filter(&node_meta);
    let selected_names: Vec<String> = selected.iter().map(|(n, _)| (*n).to_string()).collect();

    let policy = SuppressionPolicy::from_config(&hive_meta.audit, &node_meta, now.date_naive())?;
    let hive_label = hive.prefix.as_deref().unwrap_or(&hive_meta.name);
    policy.emit_expired_findings(hive_label, &mut acc.report);

    acc.report.hives_scanned += 1;
    acc.report.hosts_scanned += selected_names.len();

    let lock_params = LockCheckParams {
        hive_label,
        max_age_days: session
            .args
            .max_lock_age
            .unwrap_or(hive_meta.audit.max_lock_age_days),
        now,
    };
    let lock_outcome = check_flake_lock(&hive.flake_ref, &lock_params, &policy, &mut acc.report)?;
    acc.hives_info.push(HiveFixInfo {
        hive_label: hive_label.to_string(),
        direct_nixpkgs_inputs: lock_outcome.direct_nixpkgs_inputs,
        stale_inputs: lock_outcome.stale_inputs,
    });

    if selected_names.is_empty() {
        return Ok(policy);
    }

    let posture = load_host_posture(&session.evaluator, &hive.flake_ref, &selected_names).await?;
    for (host, facts) in &posture {
        let display = match hive.prefix.as_deref() {
            Some(prefix) => format!("{prefix}/{host}"),
            None => host.clone(),
        };
        check_host_posture(host, &display, facts, &policy, &mut acc.report);
    }

    let hive_ctx = HiveRuntimeCtx {
        hive_index,
        hive,
        hive_meta: &hive_meta,
        selected: &selected,
        selected_names: &selected_names,
    };
    collect_hive_live_and_inventory(session, &hive_ctx, &policy, acc).await?;
    Ok(policy)
}

struct HiveRuntimeCtx<'a> {
    hive_index: usize,
    hive: &'a HiveTarget,
    hive_meta: &'a crate::config::HiveMeta,
    selected: &'a [(&'a str, &'a crate::config::NodeMeta)],
    selected_names: &'a [String],
}

async fn collect_hive_live_and_inventory(
    session: &AuditSession<'_>,
    hive_ctx: &HiveRuntimeCtx<'_>,
    policy: &SuppressionPolicy,
    acc: &mut AuditAccumulator,
) -> Result<(), PlutoError> {
    let want_sbom = session.args.cve || session.args.export_sbom.is_some();
    if !session.args.live && !want_sbom {
        return Ok(());
    }

    let eval_report = session
        .evaluator
        .evaluate_jobs(&EvalOptions {
            flake_ref: hive_ctx.hive.flake_ref.clone(),
            workers: session.user_config.eval.workers,
            max_memory_mb: session.user_config.eval.max_memory_mb,
            selected_hosts: hive_ctx.selected_names.to_vec(),
        })
        .await?;
    if !eval_report.errors.is_empty() {
        for (host, err) in &eval_report.errors {
            eprintln!("✗ {host}: {err}");
        }
        return Err(PlutoError::EvalFailures {
            count: eval_report.errors.len(),
        });
    }
    let jobs: BTreeMap<String, EvaluatedHost> = eval_report.jobs;

    if session.args.live {
        let ssh = session.ssh.as_ref().expect("ssh client created for --live");
        let drift_params = LiveDriftParams {
            hive_prefix: hive_ctx.hive.prefix.as_deref(),
            selected: hive_ctx.selected,
            evaluated_jobs: &jobs,
            max_generation_age_days: session
                .args
                .max_generation_age
                .unwrap_or(hive_ctx.hive_meta.audit.max_generation_age_days),
            concurrency: hive_ctx.hive_meta.rollout.concurrency,
        };
        check_live_drift(ssh, &drift_params, policy, &mut acc.report).await;

        if want_sbom {
            let live_params = LiveInventoryParams {
                hive_index: hive_ctx.hive_index,
                hive_prefix: hive_ctx.hive.prefix.as_deref(),
                selected: hive_ctx.selected,
                concurrency: hive_ctx.hive_meta.rollout.concurrency,
            };
            collect_live_inventory(ssh, &live_params, &mut acc.inventory).await;

            let drv_params = DrvInventoryParams {
                hive_index: hive_ctx.hive_index,
                hive_prefix: hive_ctx.hive.prefix.as_deref(),
                jobs: &jobs,
                populate_packages: false,
            };
            if let Ok(outcome) =
                collect_drv_inventory(&mut acc.drv_walker, &drv_params, &mut acc.inventory).await
            {
                for (key, cves) in outcome.patch_index {
                    acc.patch_index.entry(key).or_default().extend(cves);
                }
            }
        }
    } else if want_sbom {
        let drv_params = DrvInventoryParams {
            hive_index: hive_ctx.hive_index,
            hive_prefix: hive_ctx.hive.prefix.as_deref(),
            jobs: &jobs,
            populate_packages: true,
        };
        let outcome =
            collect_drv_inventory(&mut acc.drv_walker, &drv_params, &mut acc.inventory).await?;
        if outcome.used_drv_approximation {
            acc.report.used_drv_approximation = true;
        }
    }

    Ok(())
}

fn render_audit_report(report: &AuditReport, target: &TargetArgs) -> Result<(), PlutoError> {
    let text = match target.effective_output() {
        OutputMode::Json => {
            let mut json = serde_json::to_string_pretty(report).context(SerializeJsonSnafu)?;
            json.push('\n');
            json
        }
        OutputMode::Plain | OutputMode::Tui => {
            let no_color = target.no_color
                || std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
                || !io::stdout().is_terminal();
            report.format_plain(no_color)
        }
    };
    let mut stdout = io::stdout().lock();
    if let Err(err) = stdout.write_all(text.as_bytes())
        && err.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(AuditError::WriteStdout { source: err }.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn plans_flake_updates_for_local_stale_or_vulnerable_hives_only() {
        let dir_stale = TempDir::new().unwrap();
        std::fs::write(dir_stale.path().join("flake.lock"), "{}").unwrap();
        let dir_cve = TempDir::new().unwrap();
        std::fs::write(dir_cve.path().join("flake.lock"), "{}").unwrap();
        let dir_clean = TempDir::new().unwrap();
        std::fs::write(dir_clean.path().join("flake.lock"), "{}").unwrap();

        let hives = vec![
            HiveTarget {
                prefix: Some("stale".into()),
                flake_ref: dir_stale.path().display().to_string(),
            },
            HiveTarget {
                prefix: Some("vuln".into()),
                flake_ref: format!("path:{}", dir_cve.path().display()),
            },
            HiveTarget {
                prefix: Some("clean".into()),
                flake_ref: dir_clean.path().display().to_string(),
            },
            HiveTarget {
                prefix: Some("remote".into()),
                flake_ref: "github:example/fleet".into(),
            },
        ];

        let pass = AuditPassResult {
            report: AuditReport::default(),
            hives_info: vec![
                HiveFixInfo {
                    hive_label: "stale".into(),
                    direct_nixpkgs_inputs: vec!["nixpkgs".into(), "nixpkgs-stable".into()],
                    stale_inputs: vec!["nixpkgs".into()],
                },
                HiveFixInfo {
                    hive_label: "vuln".into(),
                    direct_nixpkgs_inputs: vec!["nixpkgs".into()],
                    stale_inputs: Vec::new(),
                },
                HiveFixInfo {
                    hive_label: "clean".into(),
                    direct_nixpkgs_inputs: vec!["nixpkgs".into()],
                    stale_inputs: Vec::new(),
                },
                HiveFixInfo {
                    hive_label: "remote".into(),
                    direct_nixpkgs_inputs: vec!["nixpkgs".into()],
                    stale_inputs: vec!["nixpkgs".into()],
                },
            ],
            fixable_cve_hives: BTreeSet::from([1usize]),
        };

        let planned = plan_flake_updates(&hives, &pass);
        assert_eq!(planned.len(), 2);
        assert_eq!(planned[0].hive_label, "stale");
        assert_eq!(planned[0].inputs, vec!["nixpkgs"]);
        assert_eq!(planned[1].hive_label, "vuln");
        assert_eq!(planned[1].inputs, vec!["nixpkgs"]);
    }

    #[test]
    fn formats_short_revs_and_applied_fixes_section() {
        assert_eq!(short_rev("3d2d8f281a27d466fa54"), "3d2d8f2");
        assert_eq!(short_rev("abc"), "abc");

        let report = AuditReport {
            hives_scanned: 1,
            hosts_scanned: 2,
            fixes_applied: vec![AppliedFix {
                hive: "prod".into(),
                input: "nixpkgs".into(),
                changed: true,
                detail: "updated flake input 'nixpkgs' (3d2d8f2 -> a3a3dda)".into(),
            }],
            ..AuditReport::default()
        };
        let rendered = report.format_plain(true);
        assert!(rendered.contains("Applied fixes:"));
        assert!(rendered.contains("✓ prod  updated flake input 'nixpkgs' (3d2d8f2 -> a3a3dda)"));
        assert!(rendered.contains("Next: review flake.lock"));
    }
}
