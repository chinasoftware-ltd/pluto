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
use crate::cli::{ApplyAction, ApplyArgs, OutputMode, TargetArgs, UiMode};
use crate::config::{HiveMeta, NodeMeta};
use crate::error::{ActivateError, OpsError, PlutoError};
use crate::events::{
    ControlMsg, DeployMode, EventSender, HostPhase, LockInfo, LogStream, PlutoEvent, WaveStatus,
};
use crate::eval::{EvalOptions, EvaluatedHost};
use crate::ops::{GitUpstreamStatus, OpsContext, check_git_upstream, resolve_git_rev};
use crate::selector::HostSelector;
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget, shell_quote};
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

    let release_report = detect_release_upgrades(
        &preflight.plan_items,
        &node_meta,
        &preflight.running_releases,
    );
    confirm_release_upgrades(ctx, &release_report, args, started).await?;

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
    running_releases: BTreeMap<String, String>,
}

/// Detected NixOS release change on a target host during preflight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseUpgrade {
    pub host: String,
    pub running: String,
    pub desired: String,
}

/// Extracts a NixOS `YY.MM` release string from `VERSION_ID` or `system.nixos.release`.
pub fn parse_nixos_release(raw: &str) -> Option<String> {
    let s = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    parse_yy_mm_prefix(s)
}

fn parse_nixos_release_from_label(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(rel) = parse_yy_mm_prefix(s) {
        return Some(rel);
    }
    // system.nixos.label appends version after hyphen-separated tags, so scan right to left
    s.split('-').rev().find_map(parse_yy_mm_prefix)
}

fn parse_yy_mm_prefix(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() < 5
        || !b[0].is_ascii_digit()
        || !b[1].is_ascii_digit()
        || b[2] != b'.'
        || !b[3].is_ascii_digit()
        || !b[4].is_ascii_digit()
    {
        return None;
    }
    if b.get(5).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let month: u8 = s[3..5].parse().ok()?;
    if !(1..=12).contains(&month) {
        return None;
    }
    Some(s[..5].to_string())
}

fn needs_release_upgrade_guard(args: &ApplyArgs) -> bool {
    matches!(args.action, ApplyAction::Switch | ApplyAction::Test) && !args.allow_release_upgrade
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ReleaseCheckReport {
    upgrades: Vec<ReleaseUpgrade>,
    unknown_running: Vec<String>,
    unknown_desired: Vec<String>,
}

fn detect_release_upgrades(
    plan_items: &[BuildPlanItem],
    node_meta: &BTreeMap<String, NodeMeta>,
    running_releases: &BTreeMap<String, String>,
) -> ReleaseCheckReport {
    let mut report = ReleaseCheckReport::default();
    for item in plan_items {
        let Some(desired) = node_meta
            .get(&item.host)
            .and_then(|m| m.nixos_release.as_deref())
            .and_then(parse_nixos_release)
        else {
            report.unknown_desired.push(item.host.clone());
            continue;
        };
        let Some(running) = running_releases.get(&item.host) else {
            report.unknown_running.push(item.host.clone());
            continue;
        };
        if running != &desired {
            report.upgrades.push(ReleaseUpgrade {
                host: item.host.clone(),
                running: running.clone(),
                desired,
            });
        }
    }
    report.upgrades.sort_by(|a, b| a.host.cmp(&b.host));
    report.unknown_running.sort();
    report.unknown_desired.sort();
    report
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

    if args.force && !needs_release_upgrade_guard(args) {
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
            running_releases: BTreeMap::new(),
        };
    }

    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut tasks = JoinSet::new();
    let mut task_meta = HashMap::new();
    let probe_detail = if args.force {
        "checking target release"
    } else {
        "checking target system"
    };
    for (name, job) in jobs {
        ctx.events.emit(PlutoEvent::HostPhase {
            host: name.clone(),
            phase: HostPhase::Evaluated,
            detail: Some(probe_detail.to_string()),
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
    let mut running_releases = BTreeMap::new();
    while let Some(res) = tasks.join_next_with_id().await {
        match res {
            Ok((_, (name, _, desired, Ok(systems)))) => {
                if let Some(release) = systems.nixos_release.clone() {
                    running_releases.insert(name.clone(), release);
                }
                if !args.force && systems.matches_desired(args.action, &desired) {
                    ctx.events.emit(PlutoEvent::HostPhase {
                        host: name,
                        phase: HostPhase::Skipped,
                        detail: Some("unchanged".to_string()),
                    });
                } else {
                    to_deploy.push(name);
                }
            }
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
        running_releases,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TargetSystems {
    current: Option<String>,
    profile: Option<String>,
    nixos_release: Option<String>,
}

impl TargetSystems {
    fn parse(stdout: &str) -> Self {
        let mut out = Self::default();
        let mut rel_release = None;
        let mut ver_release = None;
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
            } else if let Some(val) = line.strip_prefix("REL=") {
                rel_release = parse_nixos_release(val);
            } else if let Some(val) = line.strip_prefix("VER=") {
                ver_release = parse_nixos_release_from_label(val);
            }
        }
        out.nixos_release = rel_release.or(ver_release);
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

fn build_target_systems_probe_cmd() -> String {
    build_target_systems_probe_cmd_for(
        "/run/current-system",
        "/nix/var/nix/profiles/system",
        &["/run/current-system/etc/os-release", "/etc/os-release"],
        "/run/current-system/nixos-version",
    )
}

fn build_target_systems_probe_cmd_for(
    current_link: &str,
    profile_link: &str,
    os_release_paths: &[&str],
    nixos_version_path: &str,
) -> String {
    let quoted_os_rels = os_release_paths
        .iter()
        .map(|p| shell_quote(p))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "REL=''; for f in {quoted_os_rels}; do \
           if [ -r \"$f\" ]; then \
             REL=$(sed -n 's/^VERSION_ID=//p' \"$f\" 2>/dev/null | head -n 1); \
             if [ -n \"$REL\" ]; then break; fi; \
           fi; \
         done; \
         printf 'CUR=%s\\nPROF=%s\\nREL=%s\\nVER=%s\\n' \
           \"$(readlink -f {cur} 2>/dev/null || true)\" \
           \"$(readlink -f {prof} 2>/dev/null || true)\" \
           \"$REL\" \
           \"$(cat {ver} 2>/dev/null || true)\"",
        cur = shell_quote(current_link),
        prof = shell_quote(profile_link),
        ver = shell_quote(nixos_version_path),
    )
}

async fn query_target_systems(ssh: &SshClient, target: &SshTarget) -> Result<TargetSystems, String> {
    let cmd = build_target_systems_probe_cmd();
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

    if io::stdin().is_terminal()
        && io::stderr().is_terminal()
        && target.effective_output() != OutputMode::Json
    {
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

/// Formats a warning listing hosts whose NixOS release will change on live activation.
pub fn format_release_upgrade_warning(
    upgrades: &[ReleaseUpgrade],
    action: ApplyAction,
    no_color: bool,
) -> String {
    let mut out = String::new();
    let badge = if no_color {
        "!".to_string()
    } else {
        "\x1b[33;1m!\x1b[0m".to_string()
    };
    let verb = match action {
        ApplyAction::Test => "testing",
        _ => "switching",
    };
    let _ = writeln!(
        out,
        "{badge} NixOS release change detected on {} host(s):",
        upgrades.len()
    );
    for item in upgrades {
        let _ = writeln!(out, "    {}: {} -> {}", item.host, item.running, item.desired);
    }
    let _ = writeln!(
        out,
        "  Live {verb} across NixOS releases can break running services."
    );
    let _ = writeln!(
        out,
        "  Recommended: run 'pluto apply boot' and reboot affected hosts first."
    );
    out
}

fn format_release_upgrade_hosts(upgrades: &[ReleaseUpgrade]) -> String {
    const MAX_SHOWN: usize = 5;
    let mut parts: Vec<String> = upgrades
        .iter()
        .take(MAX_SHOWN)
        .map(|u| format!("{}: {} -> {}", u.host, u.running, u.desired))
        .collect();
    let extra = upgrades.len().saturating_sub(MAX_SHOWN);
    if extra > 0 {
        parts.push(format!("+{extra} more"));
    }
    parts.join(", ")
}

fn format_host_list_preview(hosts: &[String]) -> String {
    const MAX_SHOWN: usize = 5;
    let mut parts: Vec<String> = hosts.iter().take(MAX_SHOWN).cloned().collect();
    let extra = hosts.len().saturating_sub(MAX_SHOWN);
    if extra > 0 {
        parts.push(format!("+{extra} more"));
    }
    parts.join(", ")
}

fn format_unknown_release_warnings(report: &ReleaseCheckReport) -> String {
    let mut out = String::new();
    if !report.unknown_desired.is_empty() {
        let _ = writeln!(
            out,
            "warning: desired NixOS release unavailable for {} host(s) ({}); release-upgrade guard skipped (update hive pluto input)",
            report.unknown_desired.len(),
            format_host_list_preview(&report.unknown_desired),
        );
    }
    if !report.unknown_running.is_empty() {
        let _ = writeln!(
            out,
            "warning: running NixOS release unavailable on {} host(s) ({}); release-upgrade guard skipped",
            report.unknown_running.len(),
            format_host_list_preview(&report.unknown_running),
        );
    }
    out
}

fn emit_unknown_release_logs(events: &EventSender, report: &ReleaseCheckReport) {
    for host in &report.unknown_desired {
        events.emit_log(
            host,
            LogStream::Stderr,
            "warning: desired NixOS release unavailable in nodeMeta (update hive pluto input); release-upgrade guard skipped",
        );
    }
    for host in &report.unknown_running {
        events.emit_log(
            host,
            LogStream::Stderr,
            "warning: could not determine running NixOS release on target; release-upgrade guard skipped",
        );
    }
}

fn can_prompt_release_upgrade(ui_mode: UiMode, stdin_is_tty: bool, stderr_is_tty: bool) -> bool {
    stdin_is_tty && stderr_is_tty && matches!(ui_mode, UiMode::Inline | UiMode::Plain)
}

struct ReleasePrompt<F> {
    started: Instant,
    stdin_is_tty: bool,
    stderr_is_tty: bool,
    read_reply: F,
}

async fn confirm_release_upgrades(
    ctx: &OpsContext<'_>,
    report: &ReleaseCheckReport,
    args: &ApplyArgs,
    started: Instant,
) -> Result<(), PlutoError> {
    confirm_release_upgrades_with(
        ctx,
        report,
        args,
        ReleasePrompt {
            started,
            stdin_is_tty: io::stdin().is_terminal(),
            stderr_is_tty: io::stderr().is_terminal(),
            read_reply: || async {
                tokio::task::spawn_blocking(|| {
                    let mut line = String::new();
                    io::stdin().read_line(&mut line).map(|_| line)
                })
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default()
            },
        },
    )
    .await
}

async fn confirm_release_upgrades_with<F, Fut>(
    ctx: &OpsContext<'_>,
    report: &ReleaseCheckReport,
    args: &ApplyArgs,
    prompt: ReleasePrompt<F>,
) -> Result<(), PlutoError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = String>,
{
    if !needs_release_upgrade_guard(args) {
        return Ok(());
    }

    emit_unknown_release_logs(&ctx.events, report);
    let unknown_warn = format_unknown_release_warnings(report);
    let ui_mode = ctx.target.effective_ui_mode();

    if report.upgrades.is_empty() {
        if !unknown_warn.is_empty() && matches!(ui_mode, UiMode::Inline | UiMode::Plain) {
            let _pause = ctx.pause_ui().await;
            eprint!("{unknown_warn}");
        }
        return Ok(());
    }

    if can_prompt_release_upgrade(ui_mode, prompt.stdin_is_tty, prompt.stderr_is_tty) {
        let _pause = ctx.pause_ui().await;
        if !unknown_warn.is_empty() {
            eprint!("{unknown_warn}");
        }
        let no_color = ctx.target.no_color
            || std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
            || !prompt.stderr_is_tty;
        eprint!(
            "{}",
            format_release_upgrade_warning(&report.upgrades, args.action, no_color)
        );
        eprint!("Continue applying across NixOS release change? [y/N]: ");
        let _ = io::stderr().flush();
        let reply = (prompt.read_reply)().await;
        if is_yes_confirmation(&reply) {
            eprintln!();
            return Ok(());
        }
        eprintln!("Aborted.");
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: PlutoError::Aborted.exit_code(),
            duration_ms: prompt.started.elapsed().as_millis() as u64,
        });
        return Err(PlutoError::Aborted);
    }

    if !unknown_warn.is_empty() && matches!(ui_mode, UiMode::Inline | UiMode::Plain) {
        let _pause = ctx.pause_ui().await;
        eprint!("{unknown_warn}");
    }
    for upgrade in &report.upgrades {
        let detail = format!(
            "NixOS release change {} -> {}: live activation across releases can break running services (run 'pluto apply boot' and reboot, or pass --allow-release-upgrade)",
            upgrade.running, upgrade.desired
        );
        ctx.events.emit_log(&upgrade.host, LogStream::Stderr, detail.clone());
        ctx.events.emit(PlutoEvent::HostPhase {
            host: upgrade.host.clone(),
            phase: HostPhase::Failed,
            detail: Some(detail),
        });
    }
    let err: PlutoError = OpsError::ReleaseUpgradeRequiresConfirmation {
        count: report.upgrades.len(),
        hosts: format_release_upgrade_hosts(&report.upgrades),
    }
    .into();
    ctx.events.emit(PlutoEvent::RunFinished {
        exit_code: err.exit_code(),
        duration_ms: prompt.started.elapsed().as_millis() as u64,
    });
    Err(err)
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
                nixos_release: None,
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
            allow_release_upgrade: false,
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
            nixos_release: None,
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
            allow_release_upgrade: false,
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

    #[test]
    fn parses_nixos_release_prefixes_and_target_systems_probe_script() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        assert_eq!(parse_nixos_release("\"25.11\"\n"), Some("25.11".to_string()));
        assert_eq!(parse_nixos_release("'26.05'"), Some("26.05".to_string()));
        assert_eq!(
            parse_nixos_release("25.11.20251201.abcdef0"),
            Some("25.11".to_string())
        );
        assert_eq!(
            parse_nixos_release("26.05pre123456.abcdef0"),
            Some("26.05".to_string())
        );
        assert_eq!(parse_nixos_release("26.11pre-git\n"), Some("26.11".to_string()));
        assert_eq!(parse_nixos_release("24.05-small"), Some("24.05".to_string()));
        assert_eq!(parse_nixos_release("25.05"), Some("25.05".to_string()));
        assert_eq!(parse_nixos_release("6.12.5"), None);
        assert_eq!(parse_nixos_release("25.13"), None);
        assert_eq!(parse_nixos_release("25.00"), None);
        assert_eq!(parse_nixos_release("25.110"), None);
        assert_eq!(parse_nixos_release(""), None);
        assert_eq!(parse_nixos_release("prod"), None);
        assert_eq!(parse_nixos_release("25."), None);
        assert_eq!(parse_nixos_release(".11"), None);

        assert_eq!(
            parse_nixos_release_from_label("lab-25.11.20251201.abcdef0"),
            Some("25.11".to_string())
        );
        assert_eq!(
            parse_nixos_release_from_label("6.12.5-25.11.20251201.abcdef0"),
            Some("25.11".to_string())
        );
        assert_eq!(
            parse_nixos_release_from_label("tag-a-26.11pre-git"),
            Some("26.11".to_string())
        );
        assert_eq!(parse_nixos_release_from_label("prod"), None);
        assert_eq!(parse_nixos_release_from_label("6.12.5-prod"), None);

        let dir = tempfile::TempDir::new().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let cur_target = root.join("cur-sys");
        let prof_target = root.join("prof-sys");
        std::fs::create_dir_all(cur_target.join("etc")).unwrap();
        std::fs::create_dir_all(&prof_target).unwrap();
        let cur_link = root.join("current-system");
        let prof_link = root.join("system-profile");
        symlink(&cur_target, &cur_link).unwrap();
        symlink(&prof_target, &prof_link).unwrap();

        let primary_os_rel = cur_target.join("etc/os-release");
        let fallback_os_rel = root.join("etc-os-release");
        let nixos_ver = cur_target.join("nixos-version");
        let run_probe = || {
            let cmd = build_target_systems_probe_cmd_for(
                cur_link.to_str().unwrap(),
                prof_link.to_str().unwrap(),
                &[
                    primary_os_rel.to_str().unwrap(),
                    fallback_os_rel.to_str().unwrap(),
                ],
                nixos_ver.to_str().unwrap(),
            );
            let out = Command::new("/bin/sh").arg("-c").arg(&cmd).output().unwrap();
            assert!(out.status.success());
            TargetSystems::parse(&String::from_utf8_lossy(&out.stdout))
        };

        std::fs::write(&primary_os_rel, "NAME=NixOS\nVERSION_ID=\"25.11\"\n").unwrap();
        std::fs::write(&nixos_ver, "prod").unwrap();
        let custom_label = run_probe();
        assert_eq!(custom_label.current.as_deref(), cur_target.to_str());
        assert_eq!(custom_label.profile.as_deref(), prof_target.to_str());
        assert_eq!(custom_label.nixos_release.as_deref(), Some("25.11"));

        std::fs::write(&nixos_ver, "6.12.5-lab-25.11.20251201.abc").unwrap();
        assert_eq!(run_probe().nixos_release.as_deref(), Some("25.11"));

        std::fs::remove_file(&primary_os_rel).unwrap();
        std::fs::write(&fallback_os_rel, "VERSION_ID=\"26.05\"\n").unwrap();
        std::fs::write(&nixos_ver, "prod").unwrap();
        assert_eq!(run_probe().nixos_release.as_deref(), Some("26.05"));

        std::fs::remove_file(&fallback_os_rel).unwrap();
        assert_eq!(run_probe().nixos_release, None);

        std::fs::write(&nixos_ver, "6.12.5-25.11.20251201.abc").unwrap();
        assert_eq!(run_probe().nixos_release.as_deref(), Some("25.11"));
    }

    #[test]
    fn detects_and_formats_release_upgrades_across_modes() {
        use crate::config::{MagicRollbackConfig, NodeAuditConfig};

        let make_node = |release: Option<&str>| NodeMeta {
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
            nixos_release: release.map(ToString::to_string),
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
        node_meta.insert("web-01".to_string(), make_node(Some("26.05")));
        node_meta.insert("db-01".to_string(), make_node(Some("25.11")));
        node_meta.insert("same-01".to_string(), make_node(Some("25.11")));
        node_meta.insert("legacy-01".to_string(), make_node(None));
        node_meta.insert("missing-ver".to_string(), make_node(Some("26.05")));

        let running = BTreeMap::from([
            ("web-01".to_string(), "25.11".to_string()),
            ("db-01".to_string(), "26.05".to_string()),
            ("same-01".to_string(), "25.11".to_string()),
            ("legacy-01".to_string(), "25.11".to_string()),
        ]);
        let plan = vec![
            make_item("web-01"),
            make_item("db-01"),
            make_item("same-01"),
            make_item("legacy-01"),
            make_item("missing-ver"),
        ];

        let report = detect_release_upgrades(&plan, &node_meta, &running);
        assert_eq!(
            report.upgrades,
            vec![
                ReleaseUpgrade {
                    host: "db-01".to_string(),
                    running: "26.05".to_string(),
                    desired: "25.11".to_string(),
                },
                ReleaseUpgrade {
                    host: "web-01".to_string(),
                    running: "25.11".to_string(),
                    desired: "26.05".to_string(),
                },
            ]
        );
        assert_eq!(report.unknown_desired, vec!["legacy-01".to_string()]);
        assert_eq!(report.unknown_running, vec!["missing-ver".to_string()]);

        let unknown_warn = format_unknown_release_warnings(&report);
        assert!(unknown_warn.contains("legacy-01"));
        assert!(unknown_warn.contains("missing-ver"));

        let warn_switch = format_release_upgrade_warning(&report.upgrades, ApplyAction::Switch, true);
        assert!(warn_switch.contains("NixOS release change detected on 2 host(s):"));
        assert!(warn_switch.contains("db-01: 26.05 -> 25.11"));
        assert!(warn_switch.contains("web-01: 25.11 -> 26.05"));
        assert!(warn_switch.contains("Live switching across NixOS releases"));
        assert!(warn_switch.contains("pluto apply boot"));

        let warn_test = format_release_upgrade_warning(&report.upgrades, ApplyAction::Test, true);
        assert!(warn_test.contains("Live testing across NixOS releases"));

        let many: Vec<ReleaseUpgrade> = (1..=7)
            .map(|i| ReleaseUpgrade {
                host: format!("n{i}"),
                running: "25.11".to_string(),
                desired: "26.05".to_string(),
            })
            .collect();
        let compact = format_release_upgrade_hosts(&many);
        assert!(compact.contains("n1: 25.11 -> 26.05"));
        assert!(compact.contains("n5: 25.11 -> 26.05"));
        assert!(compact.contains("+2 more"));
        assert!(!compact.contains("n6:"));

        let make_args = |action, force, allow| ApplyArgs {
            action,
            concurrency: None,
            canary: None,
            batch_size: None,
            max_failures: None,
            pause_between_waves: false,
            force,
            allow_release_upgrade: allow,
            no_rollback: false,
        };
        assert!(needs_release_upgrade_guard(&make_args(ApplyAction::Switch, false, false)));
        assert!(needs_release_upgrade_guard(&make_args(ApplyAction::Switch, true, false)));
        assert!(needs_release_upgrade_guard(&make_args(ApplyAction::Test, false, false)));
        assert!(needs_release_upgrade_guard(&make_args(ApplyAction::Test, true, false)));
        assert!(!needs_release_upgrade_guard(&make_args(ApplyAction::Switch, false, true)));
        assert!(!needs_release_upgrade_guard(&make_args(ApplyAction::Boot, false, false)));
        assert!(!needs_release_upgrade_guard(&make_args(ApplyAction::DryRun, false, false)));

        assert!(can_prompt_release_upgrade(UiMode::Inline, true, true));
        assert!(can_prompt_release_upgrade(UiMode::Plain, true, true));
        assert!(!can_prompt_release_upgrade(UiMode::Inline, true, false));
        assert!(!can_prompt_release_upgrade(UiMode::Plain, false, true));
        assert!(!can_prompt_release_upgrade(UiMode::Tui, true, true));
        assert!(!can_prompt_release_upgrade(UiMode::Json, true, true));
    }

    #[tokio::test]
    async fn confirm_release_upgrades_handles_tty_prompt_tui_json_unknown_and_bypass() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::Notify;

        use crate::config::UserConfig;
        use crate::eval::NixEvaluator;
        use crate::events::EventBus;
        use crate::ui::{InlineConsumerConfig, run_inline_consumer, ui_pause_channel};

        let report = ReleaseCheckReport {
            upgrades: vec![ReleaseUpgrade {
                host: "web-01".to_string(),
                running: "25.11".to_string(),
                desired: "26.05".to_string(),
            }],
            unknown_running: Vec::new(),
            unknown_desired: Vec::new(),
        };
        let make_args = |action, allow| ApplyArgs {
            action,
            concurrency: None,
            canary: None,
            batch_size: None,
            max_failures: None,
            pause_between_waves: false,
            force: true,
            allow_release_upgrade: allow,
            no_rollback: false,
        };
        let user_cfg = UserConfig::default();
        let evaluator = NixEvaluator::new();

        let target_plain = TargetArgs {
            output: Some(OutputMode::Plain),
            no_color: true,
            ..TargetArgs::default()
        };
        let (tx, rx) = EventBus::channel();
        let (pause_handle, pause_rx) = ui_pause_channel();
        let consumer = run_inline_consumer(
            rx,
            InlineConsumerConfig {
                no_color: true,
                is_replay: false,
                run_id: None,
                recorder: None,
                pause: Some(pause_rx),
            },
        );
        let ctx = OpsContext {
            target: &target_plain,
            user_config: &user_cfg,
            evaluator: &evaluator,
            events: tx,
            run_id: "r-yes",
            control_rx: Mutex::new(None),
            shutdown: Arc::new(Notify::new()),
            ui_pause: Some(pause_handle),
        };
        confirm_release_upgrades_with(
            &ctx,
            &report,
            &make_args(ApplyAction::Switch, false),
            ReleasePrompt {
                started: Instant::now(),
                stdin_is_tty: true,
                stderr_is_tty: true,
                read_reply: || async { "y\n".to_string() },
            },
        )
        .await
        .unwrap();
        drop(ctx);
        let inline_state = tokio::time::timeout(Duration::from_secs(2), consumer)
            .await
            .unwrap()
            .unwrap();
        assert!(inline_state.exit_code.is_none());

        let (tx, mut rx) = EventBus::channel();
        let ctx = OpsContext {
            target: &target_plain,
            user_config: &user_cfg,
            evaluator: &evaluator,
            events: tx,
            run_id: "r-no",
            control_rx: Mutex::new(None),
            shutdown: Arc::new(Notify::new()),
            ui_pause: None,
        };
        let err = confirm_release_upgrades_with(
            &ctx,
            &report,
            &make_args(ApplyAction::Switch, false),
            ReleasePrompt {
                started: Instant::now(),
                stdin_is_tty: true,
                stderr_is_tty: true,
                read_reply: || async { "n\n".to_string() },
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PlutoError::Aborted));
        drop(ctx);
        let mut saw_finished_1 = false;
        while let Some(env) = rx.recv().await {
            if matches!(env.event, PlutoEvent::RunFinished { exit_code: 1, .. }) {
                saw_finished_1 = true;
            }
        }
        assert!(saw_finished_1);

        let unknown_only = ReleaseCheckReport {
            upgrades: Vec::new(),
            unknown_running: vec!["h-run".to_string()],
            unknown_desired: vec!["h-des".to_string()],
        };
        let (tx, mut rx) = EventBus::channel();
        let ctx = OpsContext {
            target: &target_plain,
            user_config: &user_cfg,
            evaluator: &evaluator,
            events: tx,
            run_id: "r-unk",
            control_rx: Mutex::new(None),
            shutdown: Arc::new(Notify::new()),
            ui_pause: None,
        };
        confirm_release_upgrades_with(
            &ctx,
            &unknown_only,
            &make_args(ApplyAction::Switch, false),
            ReleasePrompt {
                started: Instant::now(),
                stdin_is_tty: false,
                stderr_is_tty: false,
                read_reply: || async { panic!("should not prompt on unknown only") },
            },
        )
        .await
        .unwrap();
        drop(ctx);
        let mut warn_hosts = Vec::new();
        while let Some(env) = rx.recv().await {
            if let PlutoEvent::HostLog { host, line, .. } = env.event
                && line.contains("release-upgrade guard skipped")
            {
                warn_hosts.push(host);
            }
        }
        warn_hosts.sort();
        assert_eq!(warn_hosts, vec!["h-des".to_string(), "h-run".to_string()]);

        for (mode, stdin_tty, stderr_tty) in [
            (OutputMode::Plain, false, true),
            (OutputMode::Plain, true, false),
            (OutputMode::Tui, true, true),
            (OutputMode::Json, true, true),
        ] {
            let target = TargetArgs {
                output: Some(mode),
                no_color: true,
                ..TargetArgs::default()
            };
            let (tx, mut rx) = EventBus::channel();
            let ctx = OpsContext {
                target: &target,
                user_config: &user_cfg,
                evaluator: &evaluator,
                events: tx,
                run_id: "r-block",
                control_rx: Mutex::new(None),
                shutdown: Arc::new(Notify::new()),
                ui_pause: None,
            };
            let prompted = Arc::new(AtomicBool::new(false));
            let prompted_ref = Arc::clone(&prompted);
            let err = confirm_release_upgrades_with(
                &ctx,
                &report,
                &make_args(ApplyAction::Switch, false),
                ReleasePrompt {
                    started: Instant::now(),
                    stdin_is_tty: stdin_tty,
                    stderr_is_tty: stderr_tty,
                    read_reply: move || async move {
                        prompted_ref.store(true, Ordering::SeqCst);
                        "y\n".to_string()
                    },
                },
            )
            .await
            .unwrap_err();
            assert!(!prompted.load(Ordering::SeqCst), "mode={mode:?}");
            assert_eq!(err.exit_code(), 2, "mode={mode:?}");
            let err_text = err.to_string();
            assert!(err_text.contains("break running services"), "err={err_text}");
            assert!(err_text.contains("pluto apply boot"), "err={err_text}");
            assert!(
                matches!(
                    err,
                    PlutoError::Ops {
                        source: OpsError::ReleaseUpgradeRequiresConfirmation { count: 1, .. }
                    }
                ),
                "mode={mode:?}, err={err}"
            );
            drop(ctx);
            let mut saw_failed = false;
            let mut saw_finished_2 = false;
            while let Some(env) = rx.recv().await {
                if matches!(
                    env.event,
                    PlutoEvent::HostPhase {
                        ref host,
                        phase: HostPhase::Failed,
                        detail: Some(ref d),
                    } if host == "web-01" && d.contains("25.11 -> 26.05") && d.contains("reboot")
                ) {
                    saw_failed = true;
                }
                if matches!(env.event, PlutoEvent::RunFinished { exit_code: 2, .. }) {
                    saw_finished_2 = true;
                }
            }
            assert!(saw_failed, "mode={mode:?}");
            assert!(saw_finished_2, "mode={mode:?}");
        }

        for (action, allow) in [
            (ApplyAction::Switch, true),
            (ApplyAction::Boot, false),
            (ApplyAction::DryRun, false),
        ] {
            let (tx, _rx) = EventBus::channel();
            let ctx = OpsContext {
                target: &target_plain,
                user_config: &user_cfg,
                evaluator: &evaluator,
                events: tx,
                run_id: "r-bypass",
                control_rx: Mutex::new(None),
                shutdown: Arc::new(Notify::new()),
                ui_pause: None,
            };
            confirm_release_upgrades_with(
                &ctx,
                &report,
                &make_args(action, allow),
                ReleasePrompt {
                    started: Instant::now(),
                    stdin_is_tty: false,
                    stderr_is_tty: false,
                    read_reply: || async { panic!("should not prompt") },
                },
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn filter_unchanged_hosts_probes_release_even_with_force_unless_allowed() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Mutex;
        use tokio::sync::Notify;

        use crate::config::{
            AuditHiveConfig, HiveMeta, MagicRollbackConfig, NodeAuditConfig, RolloutConfig,
            UserConfig,
        };
        use crate::eval::NixEvaluator;
        use crate::events::EventBus;

        let dir = tempfile::TempDir::new().unwrap();
        let probe_script = dir.path().join("fake-ssh-probe.sh");
        std::fs::write(
            &probe_script,
            concat!(
                "#!/bin/sh\n",
                "while [ $# -gt 0 ]; do\n",
                "  if [ \"$1\" = '--' ]; then shift; break; fi\n",
                "  shift\n",
                "done\n",
                "DEST=\"$1\"\n",
                "case \"$DEST\" in\n",
                "  *unchanged*)\n",
                "    printf 'CUR=/nix/store/same\\nPROF=/nix/store/same\\nREL=\"25.11\"\\nVER=prod\\n'\n",
                "    ;;\n",
                "  *offline*)\n",
                "    echo 'Connection timed out' >&2\n",
                "    exit 255\n",
                "    ;;\n",
                "  *)\n",
                "    printf 'CUR=/nix/store/old\\nPROF=/nix/store/old\\nREL=\"25.11\"\\nVER=lab-25.11.20251201.bbb\\n'\n",
                "    ;;\n",
                "esac\n",
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&probe_script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&probe_script, perms).unwrap();

        let fail_script = dir.path().join("fake-ssh-fail.sh");
        std::fs::write(&fail_script, "#!/bin/sh\nexit 1\n").unwrap();
        let mut fperms = std::fs::metadata(&fail_script).unwrap().permissions();
        fperms.set_mode(0o755);
        std::fs::set_permissions(&fail_script, fperms).unwrap();

        let hive_meta = HiveMeta {
            name: "test".to_string(),
            builder: None,
            attic: None,
            build_local: Some(true),
            audit: AuditHiveConfig::default(),
            rollout: RolloutConfig {
                concurrency: 16,
                canary: 1,
                max_failures: Some(0),
            },
        };
        let make_node = |host: &str, rel: &str| NodeMeta {
            enable: true,
            host: host.to_string(),
            user: Some("root".to_string()),
            port: None,
            proxy_jump: None,
            ssh_opts: Vec::new(),
            tags: Vec::new(),
            wave: 1,
            build_local: None,
            build_on_target: false,
            system: "x86_64-linux".to_string(),
            nixos_release: Some(rel.to_string()),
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
        let mut node_meta = BTreeMap::new();
        node_meta.insert("unchanged".to_string(), make_node("unchanged.internal", "25.11"));
        node_meta.insert("upgrading".to_string(), make_node("upgrading.internal", "26.05"));
        node_meta.insert("offline".to_string(), make_node("offline.internal", "26.05"));
        let selected: Vec<(&str, &NodeMeta)> =
            node_meta.iter().map(|(k, v)| (k.as_str(), v)).collect();
        let jobs = BTreeMap::from([
            (
                "unchanged".to_string(),
                EvaluatedHost {
                    host: "unchanged".to_string(),
                    drv_path: "/nix/store/same.drv".to_string(),
                    out_path: "/nix/store/same".to_string(),
                    system: "x86_64-linux".to_string(),
                },
            ),
            (
                "upgrading".to_string(),
                EvaluatedHost {
                    host: "upgrading".to_string(),
                    drv_path: "/nix/store/new.drv".to_string(),
                    out_path: "/nix/store/new".to_string(),
                    system: "x86_64-linux".to_string(),
                },
            ),
            (
                "offline".to_string(),
                EvaluatedHost {
                    host: "offline".to_string(),
                    drv_path: "/nix/store/off.drv".to_string(),
                    out_path: "/nix/store/off".to_string(),
                    system: "x86_64-linux".to_string(),
                },
            ),
        ]);

        let target = TargetArgs::default();
        let user_cfg = UserConfig::default();
        let evaluator = NixEvaluator::new();
        let (tx, _rx) = EventBus::channel();
        let ctx = OpsContext {
            target: &target,
            user_config: &user_cfg,
            evaluator: &evaluator,
            events: tx,
            run_id: "r-probe",
            control_rx: Mutex::new(None),
            shutdown: Arc::new(Notify::new()),
            ui_pause: None,
        };
        let ssh = Arc::new(SshClient::with_sh_script(probe_script, None).unwrap());

        let normal_args = ApplyArgs {
            action: ApplyAction::Switch,
            concurrency: Some(3),
            canary: None,
            batch_size: None,
            max_failures: None,
            pause_between_waves: false,
            force: false,
            allow_release_upgrade: false,
            no_rollback: false,
        };
        let normal_res =
            filter_unchanged_hosts(&ctx, &hive_meta, &ssh, &selected, &jobs, &normal_args).await;
        assert_eq!(normal_res.plan_items.len(), 1);
        assert_eq!(normal_res.plan_items[0].host, "upgrading");
        assert_eq!(normal_res.unreachable.len(), 1);
        assert_eq!(normal_res.unreachable[0].host, "offline");
        let normal_report =
            detect_release_upgrades(&normal_res.plan_items, &node_meta, &normal_res.running_releases);
        assert_eq!(normal_report.upgrades.len(), 1);
        assert_eq!(normal_report.upgrades[0].host, "upgrading");

        let force_args = ApplyArgs {
            force: true,
            ..normal_args.clone()
        };
        let force_res =
            filter_unchanged_hosts(&ctx, &hive_meta, &ssh, &selected, &jobs, &force_args).await;
        assert_eq!(force_res.plan_items.len(), 2);
        assert_eq!(force_res.unreachable.len(), 1);
        assert_eq!(force_res.unreachable[0].host, "offline");
        let force_report =
            detect_release_upgrades(&force_res.plan_items, &node_meta, &force_res.running_releases);
        assert_eq!(force_report.upgrades.len(), 1);
        assert_eq!(force_report.upgrades[0].host, "upgrading");

        let allow_force_args = ApplyArgs {
            force: true,
            allow_release_upgrade: true,
            ..normal_args
        };
        let fail_ssh = Arc::new(SshClient::with_sh_script(fail_script, None).unwrap());
        let bypass_res = filter_unchanged_hosts(
            &ctx,
            &hive_meta,
            &fail_ssh,
            &selected,
            &jobs,
            &allow_force_args,
        )
        .await;
        assert_eq!(bypass_res.plan_items.len(), 3);
        assert!(bypass_res.unreachable.is_empty());
        assert!(bypass_res.running_releases.is_empty());
    }
}
