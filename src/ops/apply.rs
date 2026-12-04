use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write as _};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::activate::{self, ActivateRequest, ActivateStatus};
use crate::build::{self, BuildContext, BuildMode, BuildPlanItem};
use crate::cli::{ApplyAction, ApplyArgs, OutputMode, TargetArgs};
use crate::config::{HiveMeta, NodeMeta};
use crate::error::{ActivateError, OpsError, PlutoError};
use crate::events::{
    ControlMsg, DeployMode, EventSender, HostPhase, LockInfo, LogStream, PlutoEvent, WaveStatus,
};
use crate::eval::{EvalOptions, EvaluatedHost};
use crate::ops::{GitUpstreamStatus, OpsContext, check_git_upstream, resolve_git_rev};
use crate::selector::HostSelector;
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget};
use crate::wave::{
    self, CanaryMode, HostWaveOutcome, StoppedWave, WaveGroup, WaveItemKey, WavePolicy,
    WaveRunOutcome, WaveRunnerConfig,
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
        .evaluate_jobs_streaming(
            &EvalOptions {
                flake_ref: flake_ref.to_string(),
                workers: ctx.user_config.eval.workers,
                max_memory_mb: ctx.user_config.eval.max_memory_mb,
                selected_hosts: selected_names,
            },
            &ctx.events,
        )
        .await?;

    if !eval_report.errors.is_empty() {
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: 2,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        return Err(PlutoError::EvalFailures {
            count: eval_report.errors.len(),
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

    let preflight = filter_unchanged_hosts(
        ctx,
        &hive_meta,
        &ssh,
        &selected,
        &eval_report.jobs,
        args,
    )
    .await;

    if preflight.plan_items.is_empty() {
        let exit_code = if preflight.unreachable.is_empty() { 0 } else { 1 };
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        if preflight.unreachable.is_empty() {
            return Ok(());
        }
        return Err(PlutoError::HostFailures {
            count: preflight.unreachable.len(),
        });
    }

    let policy = resolve_apply_policy(&hive_meta.rollout, args, &selected);
    let wave_plan = build_apply_waves(
        preflight.plan_items.clone(),
        &preflight.unreachable,
        &node_meta,
        &policy,
    );
    for (host, wave) in &wave_plan.reassigned {
        ctx.events.emit(PlutoEvent::HostWaveAssigned {
            host: host.clone(),
            wave: *wave,
        });
    }
    let waves = wave_plan.waves;
    let control_rx = ctx.take_control_rx();

    if let Some((stopped_idx, stopped)) = precheck_stopped_wave(&waves, &policy, control_rx.is_some())
    {
        emit_precheck_stopped_waves(&ctx.events, &waves, stopped_idx, stopped.failed);
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: 1,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        return Err(PlutoError::WaveStopped {
            wave: stopped.wave,
            failed: stopped.failed,
            rolled_back: 0,
            max_failures: stopped.max_failures,
        });
    }

    if let Err(err) = validate_rollback_windows(&preflight.plan_items, &node_meta, args) {
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: err.exit_code(),
            duration_ms: started.elapsed().as_millis() as u64,
        });
        return Err(err);
    }

    let build_ctx = BuildContext {
        hive_meta: &hive_meta,
        ssh: Arc::clone(&ssh),
        events: &ctx.events,
        run_id: ctx.run_id,
        concurrency,
        fail_fast: false,
        verbose: ctx.target.verbose > 0,
    };
    let build_outcome = build::build_all(&build_ctx, &preflight.plan_items).await;

    if !build_outcome.failed.is_empty() {
        emit_failed_build_logs(
            &hive_meta,
            &ssh,
            &preflight.plan_items,
            &build_outcome.failed,
            &ctx.events,
        )
        .await;
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: 1,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        return Err(PlutoError::HostFailures {
            count: build_outcome.failed.len() + preflight.unreachable.len(),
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
        waves,
        policy,
        args,
        lock_info: &lock_info,
        run_id: ctx.run_id,
        events: &ctx.events,
        interactive_pause_tty: std::io::stdin().is_terminal()
            && ctx.target.effective_output() != OutputMode::Json,
    };
    let outcome = execute_activations(batch, control_rx, Arc::clone(&ctx.shutdown)).await;
    finish_apply_outcome(outcome, preflight.unreachable.len(), &ctx.events, started)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrecheckFailure {
    host: String,
    wave: i32,
}

struct PreflightResult {
    plan_items: Vec<BuildPlanItem>,
    unreachable: Vec<PrecheckFailure>,
}

struct ApplyWavePlan {
    waves: Vec<WaveGroup<BuildPlanItem>>,
    reassigned: Vec<(String, i32)>,
}

enum PlanWaveEntry {
    Deploy { item: Box<BuildPlanItem>, wave: i32 },
    Unreachable { host: String, wave: i32 },
}

fn resolve_apply_policy(
    rollout: &crate::config::RolloutConfig,
    args: &ApplyArgs,
    selected: &[(&str, &NodeMeta)],
) -> WavePolicy {
    let mut policy = WavePolicy::from_rollout(rollout, args);
    // explicit canary hosts disable auto-canary even if they were skipped as unchanged
    if selected.iter().any(|(_, meta)| meta.wave <= 0)
        && matches!(policy.canary, CanaryMode::Auto(_))
    {
        policy.canary = CanaryMode::None;
    }
    policy
}

fn build_apply_waves(
    plan_items: Vec<BuildPlanItem>,
    unreachable: &[PrecheckFailure],
    node_meta: &BTreeMap<String, NodeMeta>,
    policy: &WavePolicy,
) -> ApplyWavePlan {
    let mut entries = Vec::with_capacity(plan_items.len() + unreachable.len());
    for item in plan_items {
        let wave = node_meta[&item.host].wave;
        entries.push(PlanWaveEntry::Deploy {
            item: Box::new(item),
            wave,
        });
    }
    for failed in unreachable {
        entries.push(PlanWaveEntry::Unreachable {
            host: failed.host.clone(),
            wave: failed.wave,
        });
    }

    let mut reassigned = Vec::new();
    let waves = wave::partition_waves(entries, policy, |entry| match entry {
        PlanWaveEntry::Deploy { item, wave } => WaveItemKey {
            host: &item.host,
            wave: *wave,
            canary_eligible: true,
        },
        PlanWaveEntry::Unreachable { host, wave } => WaveItemKey {
            host,
            wave: *wave,
            canary_eligible: false,
        },
    })
    .into_iter()
    .map(|group| {
        let mut items = Vec::new();
        let mut pre_failed = 0usize;
        for entry in group.items {
            match entry {
                PlanWaveEntry::Deploy { item, wave } => {
                    if group.wave != wave {
                        reassigned.push((item.host.clone(), group.wave));
                    }
                    items.push(*item);
                }
                PlanWaveEntry::Unreachable { host, wave } => {
                    if group.wave != wave {
                        reassigned.push((host, group.wave));
                    }
                    pre_failed += 1;
                }
            }
        }
        WaveGroup {
            wave: group.wave,
            items,
            pre_failed,
        }
    })
    .collect();

    ApplyWavePlan { waves, reassigned }
}

fn precheck_stopped_wave<T>(
    waves: &[WaveGroup<T>],
    policy: &WavePolicy,
    has_control: bool,
) -> Option<(usize, StoppedWave)> {
    for (idx, group) in waves.iter().enumerate() {
        let Some(limit) = policy.max_failures_for_wave(group.wave) else {
            continue;
        };
        let stop_before_build = group.wave <= 0 || (idx == 0 && !has_control);
        if group.pre_failed > limit && stop_before_build {
            return Some((
                idx,
                StoppedWave {
                    wave: group.wave,
                    failed: group.pre_failed,
                    rolled_back: 0,
                    max_failures: limit,
                },
            ));
        }
    }
    None
}

fn emit_precheck_stopped_waves<T>(
    events: &EventSender,
    waves: &[WaveGroup<T>],
    stopped_idx: usize,
    failed: usize,
) {
    for group in waves {
        events.emit(PlutoEvent::WaveState {
            wave: group.wave,
            status: WaveStatus::Pending,
            ok: 0,
            failed: 0,
            rolled_back: 0,
        });
    }
    for (idx, group) in waves.iter().enumerate() {
        let (status, wave_failed) = if idx == stopped_idx {
            (WaveStatus::Stopped, failed)
        } else {
            (WaveStatus::Aborted, 0)
        };
        events.emit(PlutoEvent::WaveState {
            wave: group.wave,
            status,
            ok: 0,
            failed: wave_failed,
            rolled_back: 0,
        });
    }
}

async fn filter_unchanged_hosts(
    ctx: &OpsContext<'_>,
    hive_meta: &HiveMeta,
    ssh: &Arc<SshClient>,
    selected: &[(&str, &NodeMeta)],
    jobs: &BTreeMap<String, EvaluatedHost>,
    args: &ApplyArgs,
) -> PreflightResult {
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
        return PreflightResult {
            plan_items,
            unreachable: Vec::new(),
        };
    }

    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut tasks = JoinSet::new();
    let mut task_meta = HashMap::new();
    for (name, job) in jobs {
        ctx.events.emit(PlutoEvent::HostPhase {
            host: name.clone(),
            phase: HostPhase::Evaluated,
            detail: Some("checking target system".to_string()),
        });
        let meta = node_lookup[name.as_str()];
        let target = SshTarget::from_node(name, meta);
        let ssh = Arc::clone(ssh);
        let sem = Arc::clone(&sem);
        let task_name = name.clone();
        let wave = meta.wave;
        let out_path = job.out_path.clone();

        let abort = tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            let systems = query_target_systems(&ssh, &target).await;
            (task_name, wave, out_path, systems)
        });
        task_meta.insert(abort.id(), (name.clone(), wave));
    }

    let mut unreachable = Vec::new();
    let mut to_deploy = Vec::new();
    while let Some(res) = tasks.join_next_with_id().await {
        match res {
            Ok((_, (name, _, desired, Ok(systems)))) if systems.matches_desired(args.action, &desired) => {
                ctx.events.emit(PlutoEvent::HostPhase {
                    host: name,
                    phase: HostPhase::Skipped,
                    detail: Some("unchanged".to_string()),
                });
            }
            Ok((_, (name, _, _, Ok(_)))) => to_deploy.push(name),
            Ok((_, (name, wave, _, Err(err)))) => {
                ctx.events.emit(PlutoEvent::HostPhase {
                    host: name.clone(),
                    phase: HostPhase::Failed,
                    detail: Some(err),
                });
                unreachable.push(PrecheckFailure { host: name, wave });
            }
            Err(err) => {
                let (host, wave) = task_meta
                    .remove(&err.id())
                    .unwrap_or_else(|| ("unknown".to_string(), 1));
                ctx.events.emit(PlutoEvent::HostPhase {
                    host: host.clone(),
                    phase: HostPhase::Failed,
                    detail: Some(err.to_string()),
                });
                unreachable.push(PrecheckFailure { host, wave });
            }
        }
    }

    to_deploy.sort();
    unreachable.sort_by(|a, b| a.wave.cmp(&b.wave).then_with(|| a.host.cmp(&b.host)));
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

    PreflightResult {
        plan_items,
        unreachable,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TargetSystems {
    current: Option<String>,
    profile: Option<String>,
}

impl TargetSystems {
    fn parse(stdout: &str) -> Self {
        let mut out = Self::default();
        for line in stdout.lines() {
            if let Some(val) = line.strip_prefix("CUR=") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    out.current = Some(trimmed.to_string());
                }
            } else if let Some(val) = line.strip_prefix("PROF=") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    out.profile = Some(trimmed.to_string());
                }
            }
        }
        out
    }

    fn matches_desired(&self, action: ApplyAction, desired: &str) -> bool {
        match action {
            ApplyAction::Switch => {
                self.current.as_deref() == Some(desired)
                    && self.profile.as_deref() == Some(desired)
            }
            ApplyAction::Test | ApplyAction::DryRun => self.current.as_deref() == Some(desired),
            // profile alone cannot prove the bootloader entry was installed cleanly
            ApplyAction::Boot => false,
        }
    }
}

async fn query_target_systems(ssh: &SshClient, target: &SshTarget) -> Result<TargetSystems, String> {
    let out = ssh
        .run(
            target,
            "printf 'CUR=%s\\nPROF=%s\\n' \"$(readlink -f /run/current-system 2>/dev/null || true)\" \"$(readlink -f /nix/var/nix/profiles/system 2>/dev/null || true)\"",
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
        let stderr = out.stderr.trim();
        return Err(if stderr.is_empty() {
            format!("target system probe exited with {}", out.exit_code)
        } else {
            stderr.to_string()
        });
    }
    Ok(TargetSystems::parse(&out.stdout))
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
    waves: Vec<WaveGroup<BuildPlanItem>>,
    policy: WavePolicy,
    args: &'a ApplyArgs,
    lock_info: &'a LockInfo,
    run_id: &'a str,
    events: &'a EventSender,
    interactive_pause_tty: bool,
}

struct HostApplyRunner {
    hive_meta: Arc<HiveMeta>,
    node_map: Arc<BTreeMap<String, NodeMeta>>,
    ssh: Arc<SshClient>,
    events: EventSender,
    lock_info: LockInfo,
    run_id: String,
    action: ApplyAction,
    no_rollback: bool,
}

impl HostApplyRunner {
    async fn run_host(&self, item: BuildPlanItem, gate: wave::WaveGate) -> HostWaveOutcome {
        let meta = self.node_map[&item.host].clone();
        let host = item.host.clone();
        let hive_meta = Arc::clone(&self.hive_meta);
        let ssh = Arc::clone(&self.ssh);
        let events = self.events.clone();
        let transfer_item = item.clone();

        let transfer = async move {
            build::transfer_closure(transfer_item.mode, &hive_meta, &ssh, &transfer_item, &events)
                .await
                .map_err(|e| e.to_string())
        };

        let ssh = Arc::clone(&self.ssh);
        let events = self.events.clone();
        let lock_info = self.lock_info.clone();
        let run_id = self.run_id.clone();
        let action = self.action;
        let no_rollback = self.no_rollback;

        run_gated_host(&host, &self.events, gate, transfer, move || async move {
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
        })
        .await
    }
}

async fn run_gated_host<T, A, AFut>(
    host: &str,
    events: &EventSender,
    mut gate: wave::WaveGate,
    transfer: T,
    activate: A,
) -> HostWaveOutcome
where
    T: std::future::Future<Output = Result<(), String>>,
    A: FnOnce() -> AFut,
    AFut: std::future::Future<Output = HostWaveOutcome>,
{
    let transfer_res = tokio::select! {
        biased;
        () = gate.wait_until_halted() => None,
        res = transfer => Some(res),
    };
    let Some(transfer_res) = transfer_res else {
        return emit_aborted_host(events, host);
    };
    if let Err(err) = transfer_res {
        if gate.is_halted() {
            return emit_aborted_host(events, host);
        }
        events.emit(PlutoEvent::HostPhase {
            host: host.to_string(),
            phase: HostPhase::Failed,
            detail: Some(err),
        });
        return HostWaveOutcome::Failed;
    }

    if !gate.wait_for_activation_clearance().await {
        return emit_aborted_host(events, host);
    }

    activate().await
}

fn emit_aborted_host(events: &EventSender, host: &str) -> HostWaveOutcome {
    events.emit(PlutoEvent::HostPhase {
        host: host.to_string(),
        phase: HostPhase::Built,
        detail: Some("aborted before activation".to_string()),
    });
    HostWaveOutcome::Aborted
}

async fn execute_activations(
    batch: ActivationBatch<'_>,
    control_rx: Option<tokio::sync::mpsc::Receiver<ControlMsg>>,
    shutdown: Arc<tokio::sync::Notify>,
) -> WaveRunOutcome {
    let sig_handle = if control_rx.is_none() {
        Some(spawn_sigint_handler(Arc::clone(&shutdown)))
    } else {
        None
    };

    let runner = Arc::new(HostApplyRunner {
        hive_meta: Arc::new(batch.hive_meta.clone()),
        node_map: Arc::new(batch.node_meta.clone()),
        ssh: Arc::clone(batch.ssh),
        events: batch.events.clone(),
        lock_info: batch.lock_info.clone(),
        run_id: batch.run_id.to_string(),
        action: batch.args.action,
        no_rollback: batch.args.no_rollback,
    });

    let outcome = wave::run_waves(
        batch.waves,
        WaveRunnerConfig {
            policy: batch.policy,
            events: batch.events.clone(),
            control_rx,
            shutdown,
            interactive_pause_tty: batch.interactive_pause_tty,
        },
        move |item, gate| {
            let runner = Arc::clone(&runner);
            async move { runner.run_host(item, gate).await }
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

fn validate_rollback_windows(
    plan_items: &[BuildPlanItem],
    node_meta: &BTreeMap<String, NodeMeta>,
    args: &ApplyArgs,
) -> Result<(), PlutoError> {
    if args.no_rollback || matches!(args.action, ApplyAction::Boot | ApplyAction::DryRun) {
        return Ok(());
    }
    for item in plan_items {
        let meta = &node_meta[&item.host];
        if meta.magic_rollback.enable {
            activate::validate_rollback_window(&item.host, &meta.magic_rollback, &meta.checks)?;
        }
    }
    Ok(())
}

fn finish_apply_outcome(
    outcome: WaveRunOutcome,
    precheck_failures: usize,
    events: &EventSender,
    started: Instant,
) -> Result<(), PlutoError> {
    if outcome.aborted_hosts > 0 {
        tracing::warn!(
            aborted_hosts = outcome.aborted_hosts,
            "deployment stopped with hosts aborted before activation"
        );
    }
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
        && precheck_failures == 0
    {
        events.emit(PlutoEvent::RunFinished {
            exit_code: 3,
            duration_ms,
        });
        return Err(err.into());
    }

    if let Some(stopped) = outcome.stopped_wave {
        events.emit(PlutoEvent::RunFinished {
            exit_code: 1,
            duration_ms,
        });
        return Err(PlutoError::WaveStopped {
            wave: stopped.wave,
            failed: stopped.failed,
            rolled_back: stopped.rolled_back,
            max_failures: stopped.max_failures,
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
    let dry_run = args.action == ApplyAction::DryRun;
    eprint!("{}", format_upstream_behind_warning(&status, no_color, dry_run));

    if dry_run {
        eprintln!();
        return Ok(());
    }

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
pub fn format_upstream_behind_warning(
    status: &GitUpstreamStatus,
    no_color: bool,
    dry_run: bool,
) -> String {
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
    if dry_run {
        let _ = writeln!(
            out,
            "  Dry-run will preview this outdated state (no hosts will be modified)."
        );
    } else {
        let _ = writeln!(out, "  Applying now may revert upstream changes.");
    }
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
        let rendered = format_upstream_behind_warning(&status, true, false);
        assert!(rendered.contains("Local branch 'master' is 7 commit(s) behind and 1 ahead of 'origin/master'"));
        assert!(rendered.contains("a1b2c3d fix: firewall"));
        assert!(rendered.contains("... (+5 more)"));
        assert!(rendered.contains("Applying now may revert upstream changes."));

        let dry_rendered = format_upstream_behind_warning(&status, true, true);
        assert!(dry_rendered.contains("Dry-run will preview this outdated state"));
        assert!(!dry_rendered.contains("revert upstream changes"));

        assert!(is_yes_confirmation("y\n"));
        assert!(is_yes_confirmation("YES "));
        assert!(!is_yes_confirmation(""));
        assert!(!is_yes_confirmation("n\n"));
        assert!(!is_yes_confirmation("nope"));
    }

    #[tokio::test]
    async fn run_gated_host_cancels_in_flight_transfer_and_emits_aborted_phase() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        use crate::events::EventBus;
        use crate::wave::{CanaryMode, WaveGroup};

        let (tx, mut rx) = EventBus::channel();
        let policy = WavePolicy {
            concurrency: 2,
            canary: CanaryMode::None,
            batch_size: None,
            max_failures: Some(0),
            pause_between_waves: false,
        };

        let transfer_started = Arc::new(Notify::new());
        let transfer_started_ref = Arc::clone(&transfer_started);
        let activate_calls = Arc::new(AtomicUsize::new(0));
        let activate_calls_ref = Arc::clone(&activate_calls);
        let events = tx.clone();

        let outcome = wave::run_waves(
            vec![WaveGroup {
                wave: 1,
                items: vec!["h1", "h2"],
                pre_failed: 0,
            }],
            WaveRunnerConfig {
                policy,
                events: tx,
                control_rx: None,
                shutdown: Arc::new(Notify::new()),
                interactive_pause_tty: false,
            },
            move |host, gate| {
                let ready = Arc::clone(&transfer_started_ref);
                let calls = Arc::clone(&activate_calls_ref);
                let ev = events.clone();
                async move {
                    if host == "h1" {
                        ready.notified().await;
                        run_gated_host(
                            host,
                            &ev,
                            gate,
                            async { Ok(()) },
                            move || async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                HostWaveOutcome::Failed
                            },
                        )
                        .await
                    } else {
                        run_gated_host(
                            host,
                            &ev,
                            gate,
                            async move {
                                ready.notify_one();
                                tokio::time::sleep(Duration::from_secs(10)).await;
                                Ok(())
                            },
                            move || async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                HostWaveOutcome::Ok
                            },
                        )
                        .await
                    }
                }
            },
        )
        .await;

        assert_eq!(activate_calls.load(Ordering::SeqCst), 1);
        assert_eq!(outcome.failed, 1);
        assert_eq!(outcome.aborted_hosts, 1);

        let mut saw_h2_aborted = false;
        while let Ok(env) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
            let Some(env) = env else { break };
            if matches!(
                env.event,
                PlutoEvent::HostPhase {
                    ref host,
                    phase: HostPhase::Built,
                    detail: Some(ref d),
                } if host == "h2" && d == "aborted before activation"
            ) {
                saw_h2_aborted = true;
            }
        }
        assert!(saw_h2_aborted);
    }

    #[test]
    fn target_systems_match_per_apply_action() {
        let same = TargetSystems::parse("CUR=/nix/store/new\nPROF=/nix/store/new\n");
        assert!(same.matches_desired(ApplyAction::Switch, "/nix/store/new"));
        assert!(same.matches_desired(ApplyAction::Test, "/nix/store/new"));
        assert!(!same.matches_desired(ApplyAction::Boot, "/nix/store/new"));
        assert!(same.matches_desired(ApplyAction::DryRun, "/nix/store/new"));

        let after_test = TargetSystems::parse("CUR=/nix/store/new\nPROF=/nix/store/old\n");
        assert!(!after_test.matches_desired(ApplyAction::Switch, "/nix/store/new"));
        assert!(after_test.matches_desired(ApplyAction::Test, "/nix/store/new"));
        assert!(!after_test.matches_desired(ApplyAction::Boot, "/nix/store/new"));
        assert!(after_test.matches_desired(ApplyAction::DryRun, "/nix/store/new"));

        let after_boot = TargetSystems::parse("CUR=/nix/store/old\nPROF=/nix/store/new\n");
        assert!(!after_boot.matches_desired(ApplyAction::Switch, "/nix/store/new"));
        assert!(!after_boot.matches_desired(ApplyAction::Test, "/nix/store/new"));
        assert!(!after_boot.matches_desired(ApplyAction::Boot, "/nix/store/new"));
        assert!(!after_boot.matches_desired(ApplyAction::DryRun, "/nix/store/new"));

        let empty = TargetSystems::parse("CUR=\nPROF=\n");
        assert!(!empty.matches_desired(ApplyAction::Switch, "/nix/store/new"));
        assert!(!empty.matches_desired(ApplyAction::Boot, "/nix/store/new"));
    }

    #[test]
    fn validate_rollback_windows_skips_boot_and_dry_run() {
        use crate::config::{MagicRollbackConfig, NodeAuditConfig};

        let mut node_meta = BTreeMap::new();
        node_meta.insert(
            "h1".to_string(),
            NodeMeta {
                enable: true,
                host: "127.0.0.1".to_string(),
                user: None,
                port: None,
                proxy_jump: None,
                ssh_opts: Vec::new(),
                tags: Vec::new(),
                wave: 1,
                build_local: None,
                build_on_target: false,
                system: "x86_64-linux".to_string(),
                attic: None,
                magic_rollback: MagicRollbackConfig {
                    enable: true,
                    activate_timeout_secs: 0,
                    soak_secs: 10,
                },
                watch_units: Vec::new(),
                checks: BTreeMap::new(),
                audit: NodeAuditConfig::default(),
            },
        );
        let plan_items = vec![BuildPlanItem {
            host: "h1".to_string(),
            drv_path: "/nix/store/a.drv".to_string(),
            out_path: "/nix/store/a".to_string(),
            system: "x86_64-linux".to_string(),
            mode: BuildMode::LocalDirect,
            target: SshTarget {
                name: "h1".to_string(),
                host: "127.0.0.1".to_string(),
                user: None,
                port: None,
                proxy_jump: None,
                ssh_opts: Vec::new(),
            },
        }];

        let make_args = |action| ApplyArgs {
            action,
            concurrency: None,
            canary: None,
            batch_size: None,
            max_failures: None,
            pause_between_waves: false,
            force: false,
            no_rollback: false,
        };

        assert!(validate_rollback_windows(&plan_items, &node_meta, &make_args(ApplyAction::Switch)).is_err());
        assert!(validate_rollback_windows(&plan_items, &node_meta, &make_args(ApplyAction::Test)).is_err());
        assert!(validate_rollback_windows(&plan_items, &node_meta, &make_args(ApplyAction::Boot)).is_ok());
        assert!(validate_rollback_windows(&plan_items, &node_meta, &make_args(ApplyAction::DryRun)).is_ok());
    }

    #[tokio::test]
    async fn build_apply_waves_prefers_reachable_auto_canary_and_stops_explicit_canary() {
        use crate::config::{MagicRollbackConfig, NodeAuditConfig, RolloutConfig};
        use crate::events::EventBus;

        let make_node = |wave| NodeMeta {
            enable: true,
            host: "127.0.0.1".to_string(),
            user: None,
            port: None,
            proxy_jump: None,
            ssh_opts: Vec::new(),
            tags: Vec::new(),
            wave,
            build_local: None,
            build_on_target: false,
            system: "x86_64-linux".to_string(),
            attic: None,
            magic_rollback: MagicRollbackConfig {
                enable: true,
                activate_timeout_secs: 120,
                soak_secs: 10,
            },
            watch_units: Vec::new(),
            checks: BTreeMap::new(),
            audit: NodeAuditConfig::default(),
        };
        let make_item = |host: &str| BuildPlanItem {
            host: host.to_string(),
            drv_path: format!("/nix/store/{host}.drv"),
            out_path: format!("/nix/store/{host}"),
            system: "x86_64-linux".to_string(),
            mode: BuildMode::LocalDirect,
            target: SshTarget {
                name: host.to_string(),
                host: "127.0.0.1".to_string(),
                user: None,
                port: None,
                proxy_jump: None,
                ssh_opts: Vec::new(),
            },
        };

        let mut node_meta = BTreeMap::new();
        node_meta.insert("alpha".to_string(), make_node(1));
        node_meta.insert("beta".to_string(), make_node(1));
        node_meta.insert("gamma".to_string(), make_node(1));

        let ffa_policy = WavePolicy {
            concurrency: 8,
            canary: CanaryMode::Auto(1),
            batch_size: None,
            max_failures: None,
            pause_between_waves: false,
        };
        let plan = build_apply_waves(
            vec![make_item("beta"), make_item("gamma")],
            &[PrecheckFailure {
                host: "alpha".to_string(),
                wave: 1,
            }],
            &node_meta,
            &ffa_policy,
        );
        assert_eq!(plan.reassigned, vec![("beta".to_string(), 0)]);
        assert_eq!(plan.waves.len(), 2);
        assert_eq!(plan.waves[0].wave, 0);
        assert_eq!(plan.waves[0].pre_failed, 0);
        assert_eq!(plan.waves[0].items.len(), 1);
        assert_eq!(plan.waves[0].items[0].host, "beta");
        assert_eq!(plan.waves[1].wave, 1);
        assert_eq!(plan.waves[1].pre_failed, 1);
        assert_eq!(plan.waves[1].items[0].host, "gamma");
        assert!(precheck_stopped_wave(&plan.waves, &ffa_policy, false).is_none());

        let unchanged_canary = make_node(0);
        let w1_a = make_node(1);
        let w1_b = make_node(1);
        let selected = vec![("c0", &unchanged_canary), ("b1", &w1_a), ("b2", &w1_b)];
        let default_args = ApplyArgs {
            action: ApplyAction::Switch,
            concurrency: None,
            canary: None,
            batch_size: None,
            max_failures: None,
            pause_between_waves: false,
            force: false,
            no_rollback: false,
        };
        let resolved = resolve_apply_policy(
            &RolloutConfig {
                concurrency: 16,
                canary: 1,
                max_failures: None,
            },
            &default_args,
            &selected,
        );
        assert_eq!(resolved.canary, CanaryMode::None);

        node_meta.insert("early".to_string(), make_node(-1));
        node_meta.insert("alpha".to_string(), make_node(0));
        let explicit_plan = build_apply_waves(
            vec![make_item("early"), make_item("beta")],
            &[PrecheckFailure {
                host: "alpha".to_string(),
                wave: 0,
            }],
            &node_meta,
            &ffa_policy,
        );
        assert_eq!(
            precheck_stopped_wave(&explicit_plan.waves, &ffa_policy, true),
            Some((
                1,
                StoppedWave {
                    wave: 0,
                    failed: 1,
                    rolled_back: 0,
                    max_failures: 0,
                }
            ))
        );

        let (tx, mut rx) = EventBus::channel();
        emit_precheck_stopped_waves(&tx, &explicit_plan.waves, 1, 1);
        drop(tx);
        let mut states = Vec::new();
        while let Some(env) = rx.recv().await {
            if let PlutoEvent::WaveState {
                wave,
                status,
                failed,
                ..
            } = env.event
                && status != WaveStatus::Pending
            {
                states.push((wave, status, failed));
            }
        }
        assert_eq!(
            states,
            vec![
                (-1, WaveStatus::Aborted, 0),
                (0, WaveStatus::Stopped, 1),
                (1, WaveStatus::Aborted, 0),
            ]
        );

        let strict_w1 = WavePolicy {
            concurrency: 8,
            canary: CanaryMode::None,
            batch_size: None,
            max_failures: Some(0),
            pause_between_waves: false,
        };
        let w1_waves = vec![WaveGroup {
            wave: 1,
            items: vec![make_item("beta")],
            pre_failed: 1,
        }];
        assert_eq!(
            precheck_stopped_wave(&w1_waves, &strict_w1, false),
            Some((
                0,
                StoppedWave {
                    wave: 1,
                    failed: 1,
                    rolled_back: 0,
                    max_failures: 0,
                }
            ))
        );
        assert!(precheck_stopped_wave(&w1_waves, &strict_w1, true).is_none());

        node_meta.insert("staging".to_string(), make_node(1));
        node_meta.insert("prod-a".to_string(), make_node(2));
        node_meta.insert("prod-b".to_string(), make_node(2));
        let strict_auto = WavePolicy {
            concurrency: 8,
            canary: CanaryMode::Auto(1),
            batch_size: None,
            max_failures: Some(0),
            pause_between_waves: false,
        };
        let blocked_plan = build_apply_waves(
            vec![make_item("prod-a"), make_item("prod-b")],
            &[PrecheckFailure {
                host: "staging".to_string(),
                wave: 1,
            }],
            &node_meta,
            &strict_auto,
        );
        assert!(blocked_plan.reassigned.is_empty());
        assert_eq!(blocked_plan.waves[0].wave, 1);
        assert_eq!(
            precheck_stopped_wave(&blocked_plan.waves, &strict_auto, false),
            Some((
                0,
                StoppedWave {
                    wave: 1,
                    failed: 1,
                    rolled_back: 0,
                    max_failures: 0,
                }
            ))
        );

        let mut strict_batch = strict_auto;
        strict_batch.batch_size = Some(2);
        let batch_blocked_plan = build_apply_waves(
            vec![make_item("beta"), make_item("gamma")],
            &[PrecheckFailure {
                host: "alpha".to_string(),
                wave: 1,
            }],
            &node_meta,
            &strict_batch,
        );
        assert_eq!(batch_blocked_plan.waves[0].wave, 1);
        assert_eq!(batch_blocked_plan.reassigned, vec![("gamma".to_string(), 2)]);
        assert_eq!(
            precheck_stopped_wave(&batch_blocked_plan.waves, &strict_batch, false),
            Some((
                0,
                StoppedWave {
                    wave: 1,
                    failed: 1,
                    rolled_back: 0,
                    max_failures: 0,
                }
            ))
        );
    }

    #[test]
    fn finish_apply_outcome_preserves_lock_held_exit_code_when_wave_stops() {
        use crate::events::EventBus;

        let (tx, _rx) = EventBus::channel();
        let lock_only = WaveRunOutcome {
            ok: 0,
            failed: 1,
            rolled_back: 0,
            aborted_hosts: 2,
            lock_err: Some(ActivateError::LockHeld {
                host: "h1".into(),
                holder: "alice".into(),
            }),
            stopped_wave: Some(StoppedWave {
                wave: 0,
                failed: 1,
                rolled_back: 0,
                max_failures: 0,
            }),
            aborted: false,
            interrupted: false,
        };
        let err = finish_apply_outcome(lock_only, 0, &tx, Instant::now()).unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(matches!(
            err,
            PlutoError::Activate {
                source: ActivateError::LockHeld { .. }
            }
        ));

        let lock_plus_precheck = WaveRunOutcome {
            ok: 0,
            failed: 1,
            rolled_back: 0,
            aborted_hosts: 2,
            lock_err: Some(ActivateError::LockHeld {
                host: "h1".into(),
                holder: "alice".into(),
            }),
            stopped_wave: Some(StoppedWave {
                wave: 0,
                failed: 1,
                rolled_back: 0,
                max_failures: 0,
            }),
            aborted: false,
            interrupted: false,
        };
        let err_pre = finish_apply_outcome(lock_plus_precheck, 1, &tx, Instant::now()).unwrap_err();
        assert_eq!(err_pre.exit_code(), 1);
        assert!(matches!(err_pre, PlutoError::WaveStopped { wave: 0, .. }));

        let multi_fail = WaveRunOutcome {
            ok: 0,
            failed: 2,
            rolled_back: 0,
            aborted_hosts: 1,
            lock_err: Some(ActivateError::LockHeld {
                host: "h1".into(),
                holder: "alice".into(),
            }),
            stopped_wave: Some(StoppedWave {
                wave: 1,
                failed: 2,
                rolled_back: 0,
                max_failures: 0,
            }),
            aborted: false,
            interrupted: false,
        };
        let err2 = finish_apply_outcome(multi_fail, 0, &tx, Instant::now()).unwrap_err();
        assert_eq!(err2.exit_code(), 1);
        assert!(matches!(err2, PlutoError::WaveStopped { wave: 1, .. }));
    }
}
