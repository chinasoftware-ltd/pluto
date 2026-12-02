use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use crate::build::{self, BuildContext, BuildMode, BuildPlanItem};
use crate::cli::BuildArgs;
use crate::config::HiveMeta;
use crate::error::PlutoError;
use crate::eval::EvalOptions;
use crate::events::{DeployMode, EventSender, HostPhase, LogStream, PlutoEvent};
use crate::ops::{OpsContext, resolve_git_rev};
use crate::selector::HostSelector;
use crate::ssh::{SshClient, SshTarget};

/// Evaluates and builds selected host closures without activating target hosts.
pub async fn run_build(
    ctx: &OpsContext<'_>,
    flake_ref: &str,
    args: &BuildArgs,
) -> Result<(), PlutoError> {
    let started = Instant::now();
    let selector = HostSelector::parse(&ctx.target.on, &ctx.target.wave)?;
    let hive_meta = ctx.evaluator.load_hive_meta(flake_ref).await?;
    let (_, node_meta) = ctx
        .evaluator
        .load_node_meta_for_selector(flake_ref, &selector)
        .await?;
    let selected = selector.filter(&node_meta);
    let git_rev = resolve_git_rev(flake_ref);

    ctx.events.emit(PlutoEvent::RunStarted {
        run_id: ctx.run_id.to_string(),
        hive: hive_meta.name.clone(),
        git_rev,
        mode: DeployMode::Build,
    });

    for &(name, meta) in &selected {
        ctx.events.emit(PlutoEvent::HostDiscovered {
            host: name.to_string(),
            wave: meta.wave,
            arch: meta.system.clone(),
            build_on_target: meta.build_on_target,
        });
        ctx.events.emit(PlutoEvent::HostPhase {
            host: name.to_string(),
            phase: HostPhase::Evaluating,
            detail: None,
        });
    }

    if selected.is_empty() {
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: 0,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        return Ok(());
    }

    let selected_names: Vec<String> = selected.iter().map(|(n, _)| (*n).to_string()).collect();
    let eval_report = ctx
        .evaluator
        .evaluate_jobs(&EvalOptions {
            flake_ref: flake_ref.to_string(),
            workers: ctx.user_config.eval.workers,
            max_memory_mb: ctx.user_config.eval.max_memory_mb,
            selected_hosts: selected_names,
        })
        .await?;

    if !eval_report.errors.is_empty() {
        for (host, err) in &eval_report.errors {
            ctx.events.emit(PlutoEvent::HostPhase {
                host: host.clone(),
                phase: HostPhase::Failed,
                detail: Some(err.clone()),
            });
        }
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: 2,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        return Err(PlutoError::EvalFailures {
            count: eval_report.errors.len(),
        });
    }

    let mut items = Vec::with_capacity(eval_report.jobs.len());
    for (name, job) in &eval_report.jobs {
        ctx.events.emit(PlutoEvent::HostPhase {
            host: name.clone(),
            phase: HostPhase::Evaluated,
            detail: Some(job.out_path.clone()),
        });
        let meta = &node_meta[name];
        items.push(BuildPlanItem {
            host: name.clone(),
            drv_path: job.drv_path.clone(),
            out_path: job.out_path.clone(),
            system: job.system.clone(),
            mode: BuildMode::resolve(ctx.target, &hive_meta, meta),
            target: SshTarget::from_node(name, meta),
        });
    }

    let ssh = Arc::new(SshClient::new(
        ctx.user_config.ssh.max_concurrent_auth,
        Some(ctx.events.clone()),
    )?);
    let concurrency = args
        .concurrency
        .unwrap_or(hive_meta.rollout.concurrency)
        .max(1);
    let build_ctx = BuildContext {
        hive_meta: &hive_meta,
        ssh: Arc::clone(&ssh),
        events: &ctx.events,
        run_id: ctx.run_id,
        concurrency,
        fail_fast: args.fail_fast,
        verbose: ctx.target.verbose > 0,
    };

    let outcome = build::build_all(&build_ctx, &items).await;
    if !outcome.failed.is_empty() {
        emit_failed_build_logs(&hive_meta, &ssh, &items, &outcome.failed, &ctx.events).await;
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: 1,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        return Err(PlutoError::HostFailures {
            count: outcome.failed.len(),
        });
    }

    for host in &outcome.succeeded {
        let out_path = eval_report
            .jobs
            .get(host)
            .map(|j| j.out_path.clone());
        ctx.events.emit(PlutoEvent::HostPhase {
            host: host.clone(),
            phase: HostPhase::Done,
            detail: out_path,
        });
    }

    ctx.events.emit(PlutoEvent::RunFinished {
        exit_code: 0,
        duration_ms: started.elapsed().as_millis() as u64,
    });
    Ok(())
}

async fn emit_failed_build_logs(
    hive_meta: &HiveMeta,
    ssh: &SshClient,
    items: &[BuildPlanItem],
    failed: &BTreeMap<String, String>,
    events: &EventSender,
) {
    for item in items {
        if !failed.contains_key(&item.host) {
            continue;
        }
        let builder_spec = hive_meta
            .builder
            .as_ref()
            .and_then(|b| b.for_system(&item.system));
        if let Ok(log) =
            build::fetch_build_log(item.mode, ssh, &item.target, builder_spec, &item.drv_path).await
        {
            let lines: Vec<&str> = log.lines().collect();
            let start = lines.len().saturating_sub(60);
            for line in &lines[start..] {
                events.emit_log(&item.host, LogStream::Stderr, *line);
            }
        }
    }
}
