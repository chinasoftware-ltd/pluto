use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal, Write};
use std::sync::Arc;

use chrono::Utc;
use snafu::ResultExt;

use crate::audit::cve::{
    DrvInventoryParams, FleetInventory, GrypeIngestOpts, LiveInventoryParams, PackageKey,
    build_cyclonedx_sbom, collect_drv_inventory, collect_live_inventory, ingest_grype_json,
    run_grype_on_sbom, write_sbom_file,
};
use crate::audit::drv::DrvWalker;
use crate::audit::posture::{
    LiveDriftParams, LockCheckParams, check_flake_lock, check_host_posture, check_live_drift,
    load_host_posture,
};
use crate::audit::{AuditReport, SuppressionPolicy};
use crate::cli::{AuditArgs, OutputMode, TargetArgs};
use crate::config::UserConfig;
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

#[derive(Default)]
struct AuditAccumulator {
    report: AuditReport,
    inventory: FleetInventory,
    patch_index: BTreeMap<PackageKey, BTreeSet<String>>,
    drv_walker: DrvWalker,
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

    let mut acc = AuditAccumulator::default();
    let mut policies = Vec::with_capacity(hives.len());

    for (hive_index, hive) in hives.iter().enumerate() {
        let policy = audit_single_hive(&session, hive_index, hive, &mut acc).await?;
        policies.push(policy);
    }

    finalize_sbom_and_cves(&session, &policies, &mut acc).await?;
    acc.report.finalize();
    if let Some(min) = args.min_severity {
        acc.report.filter_min_severity(min);
    }
    render_audit_report(&acc.report, target)?;

    if let Some(threshold) = args.fail_on {
        let exceeded = acc.report.count_at_or_above(threshold);
        if exceeded > 0 {
            return Err(PlutoError::AuditFindings { count: exceeded });
        }
    }

    Ok(())
}

async fn finalize_sbom_and_cves(
    session: &AuditSession<'_>,
    policies: &[SuppressionPolicy],
    acc: &mut AuditAccumulator,
) -> Result<(), PlutoError> {
    if !session.args.cve && session.args.export_sbom.is_none() {
        return Ok(());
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
            };
            ingest_grype_json(
                &grype_json,
                &acc.inventory,
                policies,
                ingest_opts,
                &mut acc.report,
            )?;
        }
    }
    Ok(())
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
    check_flake_lock(&hive.flake_ref, &lock_params, &policy, &mut acc.report)?;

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
