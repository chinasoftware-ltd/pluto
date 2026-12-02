use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write as _};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::activate::{self, ActivateRequest, ActivateStatus};
use crate::build::{self, BuildContext, BuildMode, BuildPlanItem};
use crate::cli::{ApplyArgs, OutputMode, TargetArgs};
use crate::config::{HiveMeta, NodeMeta};
use crate::error::{ActivateError, OpsError, PlutoError};
use crate::events::{
    ControlMsg, DeployMode, EventSender, HostPhase, LockInfo, LogStream, PlutoEvent,
};
use crate::eval::{EvalOptions, EvaluatedHost};
use crate::ops::{GitUpstreamStatus, OpsContext, check_git_upstream, resolve_git_rev};
use crate::selector::HostSelector;
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget};
use crate::wave::{
    self, HostWaveOutcome, WavePolicy, WaveRunOutcome, WaveRunnerConfig,
};

/// Runs `pluto apply` with full-eval, build-all barrier, transfer, and magic rollback.
pub async fn run_apply(
    ctx: &OpsContext<'_>,
    flake_ref: &str,
    args: &ApplyArgs,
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
        git_rev: git_rev.clone(),
        mode: DeployMode::Apply,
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

    for (name, job) in &eval_report.jobs {
        ctx.events.emit(PlutoEvent::HostPhase {
            host: name.clone(),
            phase: HostPhase::Evaluated,
            detail: Some(job.out_path.clone()),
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

    let (plan_items, check_failures) = filter_unchanged_hosts(
        ctx,
        &hive_meta,
        &ssh,
        &selected,
        &eval_report.jobs,
        args,
    )
    .await;

    if check_failures > 0 {
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: 1,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        return Err(PlutoError::HostFailures {
            count: check_failures,
        });
    }

    if plan_items.is_empty() {
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: 0,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        return Ok(());
    }

    let build_ctx = BuildContext {
        hive_meta: &hive_meta,
        ssh: Arc::clone(&ssh),
        events: &ctx.events,
        run_id: ctx.run_id,
        concurrency,
        fail_fast: args.fail_fast,
        verbose: ctx.target.verbose > 0,
    };
    let build_outcome = build::build_all(&build_ctx, &plan_items).await;

    if !build_outcome.failed.is_empty() {
        emit_failed_build_logs(&hive_meta, &ssh, &plan_items, &build_outcome.failed, &ctx.events).await;
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: 1,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        return Err(PlutoError::HostFailures {
            count: build_outcome.failed.len(),
        });
    }

    let lock_info = LockInfo {
        engineer: current_engineer(),
        git_rev,
        run_id: ctx.run_id.to_string(),
        started_at: Utc::now(),
    };

    let batch = ActivationBatch {
        hive_meta: &hive_meta,
        node_meta: &node_meta,
        ssh: &ssh,
        plan_items: &plan_items,
        args,
        lock_info: &lock_info,
        run_id: ctx.run_id,
        events: &ctx.events,
        interactive_pause_tty: std::io::stdin().is_terminal()
            && ctx.target.effective_output() != OutputMode::Json,
    };
    let control_rx = ctx.take_control_rx();
    let outcome = execute_activations(&batch, control_rx, Arc::clone(&ctx.shutdown)).await;
    finish_apply_outcome(outcome, &ctx.events, started)
}

async fn filter_unchanged_hosts(
    ctx: &OpsContext<'_>,
    hive_meta: &HiveMeta,
    ssh: &Arc<SshClient>,
    selected: &[(&str, &NodeMeta)],
    jobs: &BTreeMap<String, EvaluatedHost>,
    args: &ApplyArgs,
) -> (Vec<BuildPlanItem>, usize) {
    let concurrency = args
        .concurrency
        .unwrap_or(hive_meta.rollout.concurrency)
        .max(1);
    let mut plan_items = Vec::new();
    let mut node_lookup = BTreeMap::new();
    for &(name, meta) in selected {
        node_lookup.insert(name, meta);
    }

    if args.force {
        for (name, job) in jobs {
            let meta = node_lookup[name.as_str()];
            plan_items.push(BuildPlanItem {
                host: name.clone(),
                drv_path: job.drv_path.clone(),
                out_path: job.out_path.clone(),
                system: job.system.clone(),
                mode: BuildMode::resolve(ctx.target, hive_meta, meta),
                target: SshTarget::from_node(name, meta),
            });
        }
        return (plan_items, 0);
    }

    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut tasks = JoinSet::new();
    for (name, job) in jobs {
        let meta = node_lookup[name.as_str()];
        let target = SshTarget::from_node(name, meta);
        let ssh = Arc::clone(ssh);
        let sem = Arc::clone(&sem);
        let name = name.clone();
        let out_path = job.out_path.clone();

        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            let current = query_current_system(&ssh, &target).await;
            (name, out_path, current)
        });
    }

    let mut failures = 0usize;
    let mut to_deploy = Vec::new();
    while let Some(res) = tasks.join_next().await {
        match res {
            Ok((name, desired, Ok(Some(current)))) if current == desired => {
                ctx.events.emit(PlutoEvent::HostPhase {
                    host: name,
                    phase: HostPhase::Skipped,
                    detail: Some("unchanged".to_string()),
                });
            }
            Ok((name, _, Ok(_))) => to_deploy.push(name),
            Ok((name, _, Err(err))) => {
                ctx.events.emit(PlutoEvent::HostPhase {
                    host: name,
                    phase: HostPhase::Failed,
                    detail: Some(err),
                });
                failures += 1;
            }
            Err(err) => {
                ctx.events.emit(PlutoEvent::HostPhase {
                    host: "unknown".to_string(),
                    phase: HostPhase::Failed,
                    detail: Some(err.to_string()),
                });
                failures += 1;
            }
        }
    }

    to_deploy.sort();
    for name in to_deploy {
        let job = &jobs[&name];
        let meta = node_lookup[name.as_str()];
        plan_items.push(BuildPlanItem {
            host: name.clone(),
            drv_path: job.drv_path.clone(),
            out_path: job.out_path.clone(),
            system: job.system.clone(),
            mode: BuildMode::resolve(ctx.target, hive_meta, meta),
            target: SshTarget::from_node(&name, meta),
        });
    }

    (plan_items, failures)
}

async fn query_current_system(ssh: &SshClient, target: &SshTarget) -> Result<Option<String>, String> {
    let out = ssh
        .run(
            target,
            "readlink -f /run/current-system 2>/dev/null || true",
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(20)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    if out.exit_code != 0 {
        return Err(out.stderr.trim().to_string());
    }
    let trimmed = out.stdout.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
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
        let builder_uri = hive_meta
            .builder
            .as_ref()
            .and_then(|b| b.for_system(&item.system));
        if let Ok(log) =
            build::fetch_build_log(item.mode, ssh, &item.target, builder_uri, &item.drv_path).await
        {
            let lines: Vec<&str> = log.lines().collect();
            let start = lines.len().saturating_sub(60);
            for line in &lines[start..] {
                events.emit_log(&item.host, LogStream::Stderr, *line);
            }
        }
    }
}

struct ActivationBatch<'a> {
    hive_meta: &'a HiveMeta,
    node_meta: &'a BTreeMap<String, NodeMeta>,
    ssh: &'a Arc<SshClient>,
    plan_items: &'a [BuildPlanItem],
    args: &'a ApplyArgs,
    lock_info: &'a LockInfo,
    run_id: &'a str,
    events: &'a EventSender,
    interactive_pause_tty: bool,
}

async fn execute_activations(
    batch: &ActivationBatch<'_>,
    control_rx: Option<tokio::sync::mpsc::Receiver<ControlMsg>>,
    shutdown: Arc<tokio::sync::Notify>,
) -> WaveRunOutcome {
    let policy = WavePolicy::from_rollout(&batch.hive_meta.rollout, batch.args);
    let node_meta = batch.node_meta;
    let waves = wave::partition_waves(
        batch.plan_items.to_vec(),
        &policy,
        |item| item.host.as_str(),
        |item| node_meta[&item.host].wave,
    );

    let sig_handle = if control_rx.is_none() {
        Some(spawn_sigint_handler(Arc::clone(&shutdown)))
    } else {
        None
    };

    let hive_meta = Arc::new(batch.hive_meta.clone());
    let node_map = Arc::new(batch.node_meta.clone());
    let ssh = Arc::clone(batch.ssh);
    let events = batch.events.clone();
    let lock_info = batch.lock_info.clone();
    let run_id = batch.run_id.to_string();
    let action = batch.args.action;
    let no_rollback = batch.args.no_rollback;

    let outcome = wave::run_waves(
        waves,
        WaveRunnerConfig {
            policy,
            events: batch.events.clone(),
            control_rx,
            shutdown,
            interactive_pause_tty: batch.interactive_pause_tty,
        },
        move |item| {
            let meta = node_map[&item.host].clone();
            let hive_meta = Arc::clone(&hive_meta);
            let ssh = Arc::clone(&ssh);
            let events = events.clone();
            let lock_info = lock_info.clone();
            let run_id = run_id.clone();

            async move {
                if let Err(err) =
                    build::transfer_closure(item.mode, &hive_meta, &ssh, &item, &events).await
                {
                    events.emit(PlutoEvent::HostPhase {
                        host: item.host.clone(),
                        phase: HostPhase::Failed,
                        detail: Some(err.to_string()),
                    });
                    return HostWaveOutcome::Failed;
                }

                let req = ActivateRequest {
                    host_name: item.host,
                    target: item.target,
                    new_system: item.out_path,
                    action,
                    rollback_cfg: meta.magic_rollback,
                    no_rollback,
                    watch_units: meta.watch_units,
                    checks: meta.checks,
                    lock_info,
                    run_id,
                };
                match activate::activate_host(&ssh, &req, &events).await {
                    Ok(res) if res.status == ActivateStatus::Committed => HostWaveOutcome::Ok,
                    Ok(_) => HostWaveOutcome::RolledBack,
                    Err(err @ ActivateError::LockHeld { .. }) => HostWaveOutcome::LockHeld(err),
                    Err(_) => HostWaveOutcome::Failed,
                }
            }
        },
    )
    .await;

    if let Some(handle) = sig_handle {
        handle.abort();
    }
    outcome
}

fn spawn_sigint_handler(shutdown: Arc<tokio::sync::Notify>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!(
                "Ctrl-C received: finishing in-flight hosts safely, press Ctrl-C again to force exit"
            );
            shutdown.notify_waiters();
            if tokio::signal::ctrl_c().await.is_ok() {
                std::process::exit(130);
            }
        }
    })
}

fn finish_apply_outcome(
    outcome: WaveRunOutcome,
    events: &EventSender,
    started: Instant,
) -> Result<(), PlutoError> {
    let duration_ms = started.elapsed().as_millis() as u64;
    if outcome.interrupted {
        events.emit(PlutoEvent::RunFinished {
            exit_code: 130,
            duration_ms,
        });
        return Err(PlutoError::Interrupted);
    }

    if let Some(err) = outcome.lock_err
        && outcome.failed == 1
        && outcome.rolled_back == 0
        && outcome.circuit_breaker_tripped.is_none()
    {
        events.emit(PlutoEvent::RunFinished {
            exit_code: 3,
            duration_ms,
        });
        return Err(err.into());
    }

    if let Some((wave, failures, rolled_back)) = outcome.circuit_breaker_tripped {
        events.emit(PlutoEvent::RunFinished {
            exit_code: 1,
            duration_ms,
        });
        return Err(PlutoError::CircuitBreakerTripped {
            wave,
            failures,
            rolled_back,
        });
    }

    if outcome.aborted {
        events.emit(PlutoEvent::RunFinished {
            exit_code: 1,
            duration_ms,
        });
        return Err(PlutoError::Aborted);
    }

    let total_bad = outcome.failed + outcome.rolled_back;
    let exit_code = if total_bad == 0 { 0 } else { 1 };
    events.emit(PlutoEvent::RunFinished {
        exit_code,
        duration_ms,
    });
    if total_bad > 0 {
        return Err(PlutoError::HostFailures { count: total_bad });
    }
    Ok(())
}

/// Warns and requires confirmation before `pluto apply` if the local branch is behind upstream.
pub async fn confirm_upstream_synced(
    target: &TargetArgs,
    flake_ref: &str,
    args: &ApplyArgs,
) -> Result<(), PlutoError> {
    let Some(status) = check_git_upstream(flake_ref).await else {
        return Ok(());
    };

    let no_color = target.no_color
        || std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
        || !io::stderr().is_terminal();
    eprint!("{}", format_upstream_behind_warning(&status, no_color));

    if args.force {
        eprintln!("  Proceeding because --force was set.\n");
        return Ok(());
    }

    if io::stdin().is_terminal() && target.effective_output() != OutputMode::Json {
        eprint!("Continue applying anyway? [y/N]: ");
        let _ = io::stderr().flush();
        let reply = tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            io::stdin().read_line(&mut line).map(|_| line)
        })
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();

        if is_yes_confirmation(&reply) {
            eprintln!();
            return Ok(());
        }
        eprintln!("Aborted.");
        return Err(PlutoError::Aborted);
    }

    Err(OpsError::RepoBehindUpstream {
        branch: status.branch,
        upstream: status.upstream,
        behind: status.behind,
    }
    .into())
}

/// Formats a warning summarizing commits missing from the local branch compared to upstream.
pub fn format_upstream_behind_warning(status: &GitUpstreamStatus, no_color: bool) -> String {
    let mut out = String::new();
    let badge = if no_color {
        "!".to_string()
    } else {
        "\x1b[33;1m!\x1b[0m".to_string()
    };
    let delta = if status.ahead > 0 {
        format!(
            "{} commit(s) behind and {} ahead of '{}'",
            status.behind, status.ahead, status.upstream
        )
    } else {
        format!("{} commit(s) behind '{}'", status.behind, status.upstream)
    };
    let _ = writeln!(
        out,
        "{badge} Local branch '{}' is {delta} (forgot to git pull?):",
        status.branch
    );
    for commit in &status.missing_commits {
        let _ = writeln!(out, "    {commit}");
    }
    let remaining = status.behind.saturating_sub(status.missing_commits.len());
    if remaining > 0 {
        let _ = writeln!(out, "    ... (+{remaining} more)");
    }
    let _ = writeln!(out, "  Applying now may revert upstream changes.");
    out
}

fn is_yes_confirmation(input: &str) -> bool {
    matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

pub(crate) fn current_engineer() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_upstream_behind_warning_and_parses_confirmation() {
        let status = GitUpstreamStatus {
            branch: "master".into(),
            upstream: "origin/master".into(),
            behind: 7,
            ahead: 1,
            missing_commits: vec![
                "a1b2c3d fix: firewall".into(),
                "d4e5f6a feat: metrics".into(),
            ],
        };
        let rendered = format_upstream_behind_warning(&status, true);
        assert!(rendered.contains("Local branch 'master' is 7 commit(s) behind and 1 ahead of 'origin/master'"));
        assert!(rendered.contains("a1b2c3d fix: firewall"));
        assert!(rendered.contains("... (+5 more)"));
        assert!(rendered.contains("Applying now may revert upstream changes."));

        assert!(is_yes_confirmation("y\n"));
        assert!(is_yes_confirmation("YES "));
        assert!(!is_yes_confirmation(""));
        assert!(!is_yes_confirmation("n\n"));
        assert!(!is_yes_confirmation("nope"));
    }
}
