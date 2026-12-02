use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use snafu::ResultExt;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::build::{
    self, BuildMode, BuildPlanItem, dedup_strings, run_local_nix, run_local_stdout,
    verify_remote_out_paths,
};
use crate::cli::{DiffArgs, OutputMode, TargetArgs};
use crate::config::{BuilderSpec, HiveMeta, NodeMeta};
use crate::error::{BuildError, PlutoError, SerializeJsonSnafu};
use crate::eval::{EvalOptions, EvaluatedHost, NixEvaluator};
use crate::events::{DeployMode, EventSender, HostPhase, PlutoEvent};
use crate::ops::{OpsContext, resolve_git_rev};
use crate::selector::HostSelector;
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget, shell_quote};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvalPlanOutput<'a> {
    hive: &'a str,
    total_hosts: usize,
    selected_hosts: usize,
    waves: BTreeMap<i32, Vec<EvalPlanHost<'a>>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvalPlanHost<'a> {
    name: &'a str,
    host: &'a str,
    system: &'a str,
    build_mode: &'static str,
    builder: Option<&'a str>,
    tags: &'a [String],
}

/// Runs fast offline `--eval-only` diff output without probing target hosts.
pub async fn run_diff_eval_only(target: &TargetArgs, flake_ref: &str) -> Result<(), PlutoError> {
    let evaluator = NixEvaluator::from_target(target);
    let selector = HostSelector::parse(&target.on, &target.wave)?;
    let hive_meta = evaluator.load_hive_meta(flake_ref).await?;
    let (total_hosts, node_meta) = evaluator
        .load_node_meta_for_selector(flake_ref, &selector)
        .await?;

    let selected = selector.filter(&node_meta);

    let waves = group_eval_by_wave(target, &hive_meta, &selected);
    let output = EvalPlanOutput {
        hive: &hive_meta.name,
        total_hosts,
        selected_hosts: selected.len(),
        waves,
    };

    match target.effective_output() {
        OutputMode::Json => {
            let json = serde_json::to_string_pretty(&output).context(SerializeJsonSnafu)?;
            println!("{json}");
        }
        OutputMode::Plain | OutputMode::Tui => print_eval_plan(&output),
    }

    Ok(())
}

fn group_eval_by_wave<'a>(
    target: &TargetArgs,
    hive_meta: &'a HiveMeta,
    selected: &[(&'a str, &'a NodeMeta)],
) -> BTreeMap<i32, Vec<EvalPlanHost<'a>>> {
    let mut waves: BTreeMap<i32, Vec<EvalPlanHost<'a>>> = BTreeMap::new();
    for &(name, meta) in selected {
        let (build_mode, builder) = resolve_eval_build_mode(target, hive_meta, meta);
        waves.entry(meta.wave).or_default().push(EvalPlanHost {
            name,
            host: &meta.host,
            system: &meta.system,
            build_mode,
            builder,
            tags: &meta.tags,
        });
    }
    waves
}

fn resolve_eval_build_mode<'a>(
    target: &TargetArgs,
    hive_meta: &'a HiveMeta,
    meta: &NodeMeta,
) -> (&'static str, Option<&'a str>) {
    match BuildMode::resolve(target, hive_meta, meta) {
        BuildMode::LocalDirect => ("local-direct", None),
        BuildMode::BuildOnTarget => ("on-target", None),
        BuildMode::RemoteBuilderAttic => {
            let builder = hive_meta
                .builder
                .as_ref()
                .and_then(|b| b.for_system(&meta.system))
                .map(BuilderSpec::uri);
            ("remote-builder", builder)
        }
    }
}

fn print_eval_plan(output: &EvalPlanOutput<'_>) {
    println!(
        "Hive: {} ({} of {} hosts selected)",
        output.hive, output.selected_hosts, output.total_hosts
    );
    if output.waves.is_empty() {
        println!("No hosts matched the selector.");
        return;
    }

    for (wave, hosts) in &output.waves {
        println!("\nWave {wave} ({} hosts):", hosts.len());
        for host in hosts {
            let tags = if host.tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", host.tags.join(", "))
            };
            let builder_note = host
                .builder
                .map(|b| format!(" via {b}"))
                .unwrap_or_default();
            println!(
                "  {} ({}) {} {}{}{}",
                host.name, host.host, host.system, host.build_mode, builder_note, tags
            );
        }
    }
}

/// Strictly read-only status and paths collected from a target during `pluto diff`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanHostProbe {
    pub current_system: Option<String>,
    pub current_kernel: Option<String>,
    pub current_initrd: Option<String>,
    pub current_modules: Option<String>,
    pub current_params: Option<String>,
    pub current_etc: Option<String>,
    pub current_sw: Option<String>,
    pub sw_refs: Vec<String>,
    pub etc_links: BTreeMap<String, String>,
}

/// Extracted metadata from a NixOS `toplevel` derivation JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToplevelDrvInfo {
    pub etc_path: Option<String>,
    pub sw_path: Option<String>,
    pub kernel: Option<String>,
    pub initrd: Option<String>,
    pub modules: Option<String>,
    pub kernel_params: Option<String>,
    pub system_path_drv: Option<String>,
    pub etc_drv: Option<String>,
}

/// Package path and `buildEnv` priority extracted from `system-path.drv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwPathEntry {
    pub path: String,
    pub priority: i64,
}

/// Symlink target mapping extracted from `etc.drv`'s `buildCommand`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EtcDrvEntries {
    pub exact: BTreeMap<String, String>,
    pub glob_dirs: BTreeSet<String>,
}

/// Computed closure size and package difference between current and desired closures.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClosureDiff {
    pub added_pkgs: usize,
    pub removed_pkgs: usize,
    pub changed_pkgs: usize,
    pub added_bytes: u64,
    pub removed_bytes: u64,
    pub net_delta_bytes: i64,
    pub lines: Vec<String>,
}

struct ChangedHost {
    item: BuildPlanItem,
    probe: PlanHostProbe,
}

/// Runs strictly read-only Level 1 (eval diff) or Level 2 (`--full-diff`) diffing.
pub async fn run_diff(
    ctx: &OpsContext<'_>,
    flake_ref: &str,
    args: &DiffArgs,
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
        mode: DeployMode::Diff,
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
        return finish_diff(0, 0, args.check, &ctx.events, started);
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
    let concurrency = hive_meta.rollout.concurrency.max(1);
    let (changed, probe_failures) =
        probe_changed_hosts(ctx, &hive_meta, &ssh, &selected, &eval_report.jobs).await;

    if changed.is_empty() {
        return finish_diff(0, probe_failures, args.check, &ctx.events, started);
    }

    let diff_failures = compute_and_emit_diffs(
        ctx,
        &hive_meta,
        &ssh,
        &changed,
        args.full_diff,
        concurrency,
    )
    .await;

    finish_diff(
        changed.len().saturating_sub(diff_failures),
        probe_failures + diff_failures,
        args.check,
        &ctx.events,
        started,
    )
}

fn finish_diff(
    changed_count: usize,
    failures: usize,
    check: bool,
    events: &EventSender,
    started: Instant,
) -> Result<(), PlutoError> {
    let duration_ms = started.elapsed().as_millis() as u64;
    if failures > 0 {
        events.emit(PlutoEvent::RunFinished {
            exit_code: 1,
            duration_ms,
        });
        return Err(PlutoError::HostFailures { count: failures });
    }
    if check && changed_count > 0 {
        events.emit(PlutoEvent::RunFinished {
            exit_code: 2,
            duration_ms,
        });
        return Err(PlutoError::DriftDetected {
            count: changed_count,
        });
    }
    events.emit(PlutoEvent::RunFinished {
        exit_code: 0,
        duration_ms,
    });
    Ok(())
}

/// Builds the strictly read-only shell command run on targets during `pluto diff`.
pub fn build_plan_probe_cmd() -> &'static str {
    "echo \"CURRENT_SYSTEM=$(readlink -f /run/current-system 2>/dev/null || true)\"; \
     echo \"CURRENT_KERNEL=$(readlink -f /run/current-system/kernel 2>/dev/null || true)\"; \
     echo \"CURRENT_INITRD=$(readlink -f /run/current-system/initrd 2>/dev/null || true)\"; \
     echo \"CURRENT_MODULES=$(readlink -f /run/current-system/kernel-modules 2>/dev/null || true)\"; \
     echo \"CURRENT_PARAMS=$(cat /run/current-system/kernel-params 2>/dev/null || true)\"; \
     echo \"CURRENT_ETC=$(readlink -f /run/current-system/etc 2>/dev/null || true)\"; \
     echo \"CURRENT_SW=$(readlink -f /run/current-system/sw 2>/dev/null || true)\"; \
     echo 'SW_REFS_BEGIN'; \
     nix-store -q --references /run/current-system/sw 2>/dev/null || true; \
     echo 'SW_REFS_END'; \
     echo 'ETC_LINKS_BEGIN'; \
     find /run/current-system/etc/ -type l -printf '%P\\t%l\\n' 2>/dev/null || true; \
     echo 'ETC_LINKS_END'"
}

/// Parses stdout produced by `build_plan_probe_cmd`.
pub fn parse_plan_probe(stdout: &str) -> PlanHostProbe {
    let mut probe = PlanHostProbe::default();
    let mut section = ProbeSection::Headers;

    for line in stdout.lines() {
        match line {
            "SW_REFS_BEGIN" => section = ProbeSection::SwRefs,
            "SW_REFS_END" | "ETC_LINKS_END" => section = ProbeSection::Headers,
            "ETC_LINKS_BEGIN" => section = ProbeSection::EtcLinks,
            _ => match section {
                ProbeSection::SwRefs => {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        probe.sw_refs.push(trimmed.to_string());
                    }
                }
                ProbeSection::EtcLinks => {
                    if let Some((rel, target)) = line.split_once('\t')
                        && !rel.is_empty()
                    {
                        probe
                            .etc_links
                            .insert(rel.to_string(), target.trim().to_string());
                    }
                }
                ProbeSection::Headers => parse_probe_header_line(&mut probe, line),
            },
        }
    }

    probe
}

#[derive(Clone, Copy)]
enum ProbeSection {
    Headers,
    SwRefs,
    EtcLinks,
}

fn parse_probe_header_line(probe: &mut PlanHostProbe, line: &str) {
    let Some((key, val)) = line.split_once('=') else {
        return;
    };
    let val = val.trim();
    let opt = (!val.is_empty()).then(|| val.to_string());
    match key {
        "CURRENT_SYSTEM" => probe.current_system = opt,
        "CURRENT_KERNEL" | "BOOTED_KERNEL" => probe.current_kernel = opt,
        "CURRENT_INITRD" | "BOOTED_INITRD" => probe.current_initrd = opt,
        "CURRENT_MODULES" | "BOOTED_MODULES" => probe.current_modules = opt,
        "CURRENT_PARAMS" | "BOOTED_PARAMS" => probe.current_params = opt,
        "CURRENT_ETC" => probe.current_etc = opt,
        "CURRENT_SW" => probe.current_sw = opt,
        _ => {}
    }
}

async fn probe_changed_hosts(
    ctx: &OpsContext<'_>,
    hive_meta: &HiveMeta,
    ssh: &Arc<SshClient>,
    selected: &[(&str, &NodeMeta)],
    jobs: &BTreeMap<String, EvaluatedHost>,
) -> (Vec<ChangedHost>, usize) {
    let concurrency = hive_meta.rollout.concurrency.max(1);
    let mut node_lookup = BTreeMap::new();
    for &(name, meta) in selected {
        node_lookup.insert(name, meta);
    }

    let sem = Arc::new(Semaphore::new(concurrency));
    let mut tasks = JoinSet::new();
    for (name, job) in jobs {
        let meta = node_lookup[name.as_str()];
        let item = BuildPlanItem {
            host: name.clone(),
            drv_path: job.drv_path.clone(),
            out_path: job.out_path.clone(),
            system: job.system.clone(),
            mode: BuildMode::resolve(ctx.target, hive_meta, meta),
            target: SshTarget::from_node(name, meta),
        };
        let ssh = Arc::clone(ssh);
        let sem = Arc::clone(&sem);
        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            let probe = probe_one_target(&ssh, &item.target).await;
            (item, probe)
        });
    }

    let mut changed = Vec::new();
    let mut failures = 0usize;
    while let Some(res) = tasks.join_next().await {
        match res {
            Ok((item, Ok(probe)))
                if probe.current_system.as_deref() == Some(item.out_path.as_str()) =>
            {
                ctx.events.emit(PlutoEvent::HostPhase {
                    host: item.host,
                    phase: HostPhase::Skipped,
                    detail: Some("unchanged".to_string()),
                });
            }
            Ok((item, Ok(probe))) => changed.push(ChangedHost { item, probe }),
            Ok((item, Err(err))) => {
                ctx.events.emit(PlutoEvent::HostPhase {
                    host: item.host,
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

    changed.sort_by(|a, b| a.item.host.cmp(&b.item.host));
    (changed, failures)
}

async fn probe_one_target(ssh: &SshClient, target: &SshTarget) -> Result<PlanHostProbe, String> {
    let out = ssh
        .run(
            target,
            build_plan_probe_cmd(),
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
    Ok(parse_plan_probe(&out.stdout))
}

struct Level1Drvs {
    toplevels: BTreeMap<String, ToplevelDrvInfo>,
    sw_entries: BTreeMap<String, Vec<SwPathEntry>>,
    etc_entries: BTreeMap<String, EtcDrvEntries>,
}

async fn compute_and_emit_diffs(
    ctx: &OpsContext<'_>,
    hive_meta: &HiveMeta,
    ssh: &Arc<SshClient>,
    changed: &[ChangedHost],
    full_diff: bool,
    concurrency: usize,
) -> usize {
    let drvs = match load_level1_drvs(changed).await {
        Ok(d) => d,
        Err(err) => {
            for host in changed {
                emit_diff_failure(&ctx.events, &host.item.host, &err.to_string());
            }
            return changed.len();
        }
    };

    let level2 = if full_diff {
        Some(collect_level2_closures(ctx, hive_meta, ssh, changed, concurrency).await)
    } else {
        None
    };

    let mut failures = 0usize;
    for host in changed {
        let name = &host.item.host;
        if let Some(l2) = &level2
            && let Some(err) = l2.errors.get(name)
        {
            emit_diff_failure(&ctx.events, name, err);
            failures += 1;
            continue;
        }

        let toplevel = drvs
            .toplevels
            .get(&host.item.drv_path)
            .cloned()
            .unwrap_or_default();
        let sw_outputs = toplevel
            .system_path_drv
            .as_deref()
            .and_then(|d| drvs.sw_entries.get(d))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let etc_desired = toplevel.etc_drv.as_deref().and_then(|d| drvs.etc_entries.get(d));

        let (reboot_required, summary, raw_diff) = match &level2 {
            Some(l2) if host.item.mode != BuildMode::BuildOnTarget => {
                build_level2_host_diff(host, &toplevel, etc_desired, l2)
            }
            Some(_) => {
                let (reboot, mut summary, raw) =
                    build_level1_host_diff(&host.probe, &toplevel, sw_outputs, etc_desired);
                summary.push_str(" (eval-only: buildOnTarget host not mutated)");
                (reboot, summary, raw)
            }
            None => build_level1_host_diff(&host.probe, &toplevel, sw_outputs, etc_desired),
        };

        ctx.events.emit(PlutoEvent::HostDiff {
            host: name.clone(),
            reboot_required,
            summary,
            raw_diff,
        });
        ctx.events.emit(PlutoEvent::HostPhase {
            host: name.clone(),
            phase: HostPhase::Done,
            detail: None,
        });
    }

    failures
}

async fn load_level1_drvs(changed: &[ChangedHost]) -> Result<Level1Drvs, BuildError> {
    let toplevels = load_toplevel_drvs(changed).await?;
    let sw_entries = load_system_path_drvs(&toplevels).await?;
    let etc_entries = load_etc_drvs(&toplevels).await?;
    Ok(Level1Drvs {
        toplevels,
        sw_entries,
        etc_entries,
    })
}

fn emit_diff_failure(events: &EventSender, host: &str, reason: &str) {
    events.emit(PlutoEvent::HostPhase {
        host: host.to_string(),
        phase: HostPhase::Failed,
        detail: Some(reason.to_string()),
    });
}

async fn load_toplevel_drvs(
    changed: &[ChangedHost],
) -> Result<BTreeMap<String, ToplevelDrvInfo>, BuildError> {
    let drvs = dedup_strings(changed.iter().map(|c| c.item.drv_path.as_str()));
    let json = show_derivations(&drvs).await?;
    let obj = json.as_object().ok_or_else(|| BuildError::CommandFailed {
        program: "nix derivation show".into(),
        context: "parsing toplevel derivations".into(),
        code: 1,
        stderr: "expected JSON object".into(),
    })?;

    let mut out = BTreeMap::new();
    for drv in drvs {
        if let Some(val) = obj.get(&drv) {
            out.insert(drv, parse_toplevel_drv(val));
        }
    }
    Ok(out)
}

async fn load_system_path_drvs(
    toplevels: &BTreeMap<String, ToplevelDrvInfo>,
) -> Result<BTreeMap<String, Vec<SwPathEntry>>, BuildError> {
    let sw_drvs = dedup_strings(
        toplevels
            .values()
            .filter_map(|t| t.system_path_drv.as_deref()),
    );
    if sw_drvs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let json = show_derivations(&sw_drvs).await?;
    let obj = json.as_object().ok_or_else(|| BuildError::CommandFailed {
        program: "nix derivation show".into(),
        context: "parsing system-path derivations".into(),
        code: 1,
        stderr: "expected JSON object".into(),
    })?;

    let mut out = BTreeMap::new();
    for drv in sw_drvs {
        if let Some(val) = obj.get(&drv) {
            out.insert(drv, parse_system_path_entries(val));
        }
    }
    Ok(out)
}

async fn load_etc_drvs(
    toplevels: &BTreeMap<String, ToplevelDrvInfo>,
) -> Result<BTreeMap<String, EtcDrvEntries>, BuildError> {
    let etc_drvs = dedup_strings(toplevels.values().filter_map(|t| t.etc_drv.as_deref()));
    if etc_drvs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let json = show_derivations(&etc_drvs).await?;
    let obj = json.as_object().ok_or_else(|| BuildError::CommandFailed {
        program: "nix derivation show".into(),
        context: "parsing etc derivations".into(),
        code: 1,
        stderr: "expected JSON object".into(),
    })?;

    let mut out = BTreeMap::new();
    for drv in etc_drvs {
        if let Some(val) = obj.get(&drv) {
            out.insert(drv, parse_etc_drv(val));
        }
    }
    Ok(out)
}

async fn show_derivations(drvs: &[String]) -> Result<serde_json::Value, BuildError> {
    let mut args = vec!["derivation".to_string(), "show".to_string()];
    for drv in drvs {
        args.push(format!("{drv}^*"));
    }
    let stdout = run_local_stdout("nix", &args, None, "nix derivation show").await?;
    serde_json::from_str(&stdout).map_err(|err| BuildError::CommandFailed {
        program: "nix derivation show".into(),
        context: "json decode".into(),
        code: 1,
        stderr: err.to_string(),
    })
}

/// Parses one Nix derivation entry for a NixOS `toplevel` derivation.
pub fn parse_toplevel_drv(drv: &serde_json::Value) -> ToplevelDrvInfo {
    let mut info = ToplevelDrvInfo::default();
    let env = drv.get("env");
    let json_blob = env
        .and_then(|e| e.get("__json"))
        .and_then(|v| v.as_str())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());

    let build_cmd = json_blob
        .as_ref()
        .and_then(|j| j.get("buildCommand"))
        .and_then(|v| v.as_str())
        .or_else(|| env.and_then(|e| e.get("buildCommand")).and_then(|v| v.as_str()))
        .unwrap_or_default();

    for line in build_cmd.lines() {
        let trimmed = line.trim();
        if let Some(target) = extract_out_symlink(trimmed, "$out/etc") {
            info.etc_path = Some(target);
        } else if let Some(target) = extract_out_symlink(trimmed, "$out/sw") {
            info.sw_path = Some(target);
        } else if let Some(target) = extract_out_symlink(trimmed, "$out/kernel") {
            info.kernel = Some(target);
        } else if let Some(target) = extract_out_symlink(trimmed, "$out/kernel-modules") {
            info.modules = Some(target);
        } else if let Some(target) = extract_out_symlink(trimmed, "$out/initrd") {
            info.initrd = Some(target);
        }
    }

    let kp_val = json_blob
        .as_ref()
        .and_then(|j| j.get("kernelParams"))
        .or_else(|| env.and_then(|e| e.get("kernelParams")));
    info.kernel_params = kp_val.and_then(parse_kernel_params_value);

    if let Some(inputs) = drv.get("inputDrvs").and_then(|v| v.as_object()) {
        info.system_path_drv = inputs
            .keys()
            .find(|k| k.ends_with("-system-path.drv"))
            .cloned();
        info.etc_drv = inputs.keys().find(|k| k.ends_with("-etc.drv")).cloned();
    }

    info
}

fn extract_out_symlink(line: &str, dest: &str) -> Option<String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.first().copied() != Some("ln") || tokens.last().copied() != Some(dest) {
        return None;
    }
    let target = tokens.get(tokens.len().checked_sub(2)?)?;
    let cleaned = target.trim_matches(|c| c == '"' || c == '\'');
    if cleaned.starts_with("/nix/store/") {
        Some(cleaned.to_string())
    } else {
        None
    }
}

fn parse_kernel_params_value(val: &serde_json::Value) -> Option<String> {
    if let Some(arr) = val.as_array() {
        let parts: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
        return Some(parts.join(" "));
    }
    val.as_str().map(|s| s.trim().to_string())
}

/// Parses one Nix derivation entry for `system-path.drv` into referenced package store paths.
pub fn parse_system_path_drv(drv: &serde_json::Value) -> Vec<String> {
    parse_system_path_entries(drv)
        .into_iter()
        .map(|e| e.path)
        .collect()
}

/// Parses `system-path.drv` outputs together with their `buildEnv` priorities.
pub fn parse_system_path_entries(drv: &serde_json::Value) -> Vec<SwPathEntry> {
    let env = drv.get("env");
    if let Some(raw_json) = env.and_then(|e| e.get("__json")).and_then(|v| v.as_str())
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(raw_json)
        && let Some(chosen) = parsed.get("chosenOutputs").and_then(|v| v.as_array())
    {
        let mut by_path: BTreeMap<String, i64> = BTreeMap::new();
        for entry in chosen {
            let prio = entry.get("priority").and_then(|v| v.as_i64()).unwrap_or(5);
            if let Some(arr) = entry.get("paths").and_then(|v| v.as_array()) {
                for p in arr.iter().filter_map(|v| v.as_str()) {
                    by_path
                        .entry(p.to_string())
                        .and_modify(|cur| *cur = (*cur).min(prio))
                        .or_insert(prio);
                }
            }
        }
        if !by_path.is_empty() {
            return by_path
                .into_iter()
                .map(|(path, priority)| SwPathEntry { path, priority })
                .collect();
        }
    }

    if let Some(raw_pkgs) = env.and_then(|e| e.get("pkgs")).and_then(|v| v.as_str()) {
        if let Ok(arr) = serde_json::from_str::<Vec<String>>(raw_pkgs) {
            return arr
                .into_iter()
                .map(|path| SwPathEntry { path, priority: 5 })
                .collect();
        }
        let split: Vec<SwPathEntry> = raw_pkgs
            .split_whitespace()
            .map(|p| SwPathEntry {
                path: p.to_string(),
                priority: 5,
            })
            .collect();
        if !split.is_empty() {
            return split;
        }
    }

    drv.get("inputDrvs")
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.keys()
                .map(|k| SwPathEntry {
                    path: k.strip_suffix(".drv").unwrap_or(k).to_string(),
                    priority: 5,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Parses `makeEtcEntry` invocations in `etc.drv`'s `buildCommand` into `/etc` file targets.
pub fn parse_etc_drv(drv: &serde_json::Value) -> EtcDrvEntries {
    let mut out = EtcDrvEntries::default();
    let Some(cmd) = drv
        .get("env")
        .and_then(|e| e.get("buildCommand"))
        .and_then(|v| v.as_str())
    else {
        return out;
    };

    for line in cmd.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("makeEtcEntry ") else {
            continue;
        };
        let tokens = split_shell_words_simple(rest);
        let (Some(src), Some(target)) = (tokens.first(), tokens.get(1)) else {
            continue;
        };
        let target_clean = target.trim_start_matches('/');
        if target_clean.is_empty() {
            continue;
        }
        if src.contains('*') {
            out.glob_dirs.insert(target_clean.to_string());
        } else if src.starts_with('/') {
            out.exact.insert(target_clean.to_string(), src.clone());
        }
    }

    out
}

fn split_shell_words_simple(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => current.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    words.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn build_level1_host_diff(
    probe: &PlanHostProbe,
    toplevel: &ToplevelDrvInfo,
    sw_entries: &[SwPathEntry],
    etc_desired: Option<&EtcDrvEntries>,
) -> (bool, String, String) {
    let (reboot_required, boot_lines) = compute_reboot_diff(probe, toplevel);
    let mut pkg_lines = Vec::new();
    let (mut added, mut removed, mut changed) = (0usize, 0usize, 0usize);

    let sw_changed = probe.current_sw.is_none()
        || toplevel.sw_path.is_none()
        || probe.current_sw != toplevel.sw_path;
    if sw_changed && !sw_entries.is_empty() {
        let pkg_diff = diff_sw_entries(&probe.sw_refs, sw_entries);
        added = pkg_diff.added;
        removed = pkg_diff.removed;
        changed = pkg_diff.changed;
        pkg_lines = pkg_diff.lines;
    }

    let etc_changed = probe.current_etc.is_none()
        || toplevel.etc_path.is_none()
        || probe.current_etc != toplevel.etc_path;
    let etc_lines = compute_etc_diff_lines(etc_changed, &probe.etc_links, etc_desired);

    let mut lines = boot_lines;
    lines.extend(pkg_lines);
    lines.extend(etc_lines.iter().cloned());
    if lines.is_empty() {
        lines.push("~ system configuration".to_string());
    }

    let summary = format_diff_summary(
        added,
        removed,
        changed,
        None,
        etc_lines.len(),
        etc_changed,
    );
    (reboot_required, summary, format_diff_body(&lines))
}

fn build_level2_host_diff(
    host: &ChangedHost,
    toplevel: &ToplevelDrvInfo,
    etc_desired: Option<&EtcDrvEntries>,
    l2: &Level2Closures,
) -> (bool, String, String) {
    let (reboot_required, boot_lines) = compute_reboot_diff(&host.probe, toplevel);
    let etc_changed = host.probe.current_etc.is_none()
        || toplevel.etc_path.is_none()
        || host.probe.current_etc != toplevel.etc_path;
    let etc_lines = compute_etc_diff_lines(etc_changed, &host.probe.etc_links, etc_desired);

    let Some(built_closure) = l2.built_closures.get(&host.item.out_path) else {
        return build_level1_host_diff(&host.probe, toplevel, &[], etc_desired);
    };
    let current_closure = l2
        .target_closures
        .get(&host.item.host)
        .cloned()
        .unwrap_or_default();

    let closure_diff = diff_closures(&current_closure, built_closure);

    // Merge exact post-buildEnv `/sw` top-level package diffs so newly exposed CLI binaries appear
    // even if a library output of the same package was already in the transitive closure.
    let mut pkg_lines = Vec::new();
    let mut seen_lines = BTreeSet::new();
    let mut added = closure_diff.added_pkgs;
    let mut removed = closure_diff.removed_pkgs;
    let mut changed = closure_diff.changed_pkgs;

    if let Some(desired_sw_refs) = l2.built_sw_refs.get(&host.item.out_path)
        && host.probe.current_sw != toplevel.sw_path
    {
        let sw_diff = diff_package_sets(&host.probe.sw_refs, desired_sw_refs);
        for line in sw_diff.lines {
            if seen_lines.insert(line.clone()) {
                if line.starts_with("+ ") {
                    added += 1;
                } else if line.starts_with("- ") {
                    removed += 1;
                } else if line.starts_with("~ ") {
                    changed += 1;
                }
                pkg_lines.push(line);
            }
        }
    }
    for line in closure_diff.lines {
        if seen_lines.insert(line.clone()) {
            pkg_lines.push(line);
        } else if line.starts_with("+ ") {
            added = added.saturating_sub(1);
        } else if line.starts_with("- ") {
            removed = removed.saturating_sub(1);
        } else if line.starts_with("~ ") {
            changed = changed.saturating_sub(1);
        }
    }

    let mut lines = boot_lines;
    lines.extend(pkg_lines);
    lines.extend(etc_lines.iter().cloned());
    if lines.is_empty() {
        lines.push("~ system configuration".to_string());
    }

    let size_note = Some((closure_diff.net_delta_bytes, closure_diff.added_bytes));
    let summary = format_diff_summary(
        added,
        removed,
        changed,
        size_note,
        etc_lines.len(),
        etc_changed,
    );
    (reboot_required, summary, format_diff_body(&lines))
}

fn compute_etc_diff_lines(
    etc_changed: bool,
    current_links: &BTreeMap<String, String>,
    desired: Option<&EtcDrvEntries>,
) -> Vec<String> {
    if !etc_changed {
        return Vec::new();
    }
    let Some(desired) = desired else {
        return vec!["~ /etc".to_string()];
    };
    if current_links.is_empty() || desired.exact.is_empty() {
        return vec!["~ /etc".to_string()];
    }

    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();

    for (rel, new_src) in &desired.exact {
        match current_links.get(rel) {
            None => added.push(format!("+ /etc/{rel}")),
            Some(old_src) if old_src != new_src => modified.push(format!("~ /etc/{rel}")),
            Some(_) => {}
        }
    }
    for rel in current_links.keys() {
        if desired.exact.contains_key(rel) || is_under_glob_dir(rel, &desired.glob_dirs) {
            continue;
        }
        removed.push(format!("- /etc/{rel}"));
    }

    let mut out = added;
    out.extend(modified);
    out.extend(removed);
    if out.is_empty() {
        out.push("~ /etc".to_string());
    }
    out
}

fn is_under_glob_dir(rel: &str, glob_dirs: &BTreeSet<String>) -> bool {
    glob_dirs
        .iter()
        .any(|dir| rel == dir || rel.starts_with(&format!("{dir}/")))
}

fn format_diff_summary(
    added: usize,
    removed: usize,
    changed: usize,
    size_note: Option<(i64, u64)>,
    etc_count: usize,
    etc_changed: bool,
) -> String {
    let mut parts = Vec::new();
    let mut pkg_bits = Vec::new();
    if added > 0 {
        pkg_bits.push(format!("+{added}"));
    }
    if changed > 0 {
        pkg_bits.push(format!("~{changed}"));
    }
    if removed > 0 {
        pkg_bits.push(format!("-{removed}"));
    }
    if !pkg_bits.is_empty() {
        let total = added + removed + changed;
        let noun = if total == 1 { "pkg" } else { "pkgs" };
        parts.push(format!("{} {noun}", pkg_bits.join(" ")));
    }
    if let Some((net_delta, pull_bytes)) = size_note {
        parts.push(format!(
            "net {}, {} to pull",
            format_bytes_signed(net_delta),
            format_bytes_unsigned(pull_bytes)
        ));
    }
    if etc_changed {
        if etc_count > 0 {
            let noun = if etc_count == 1 { "file" } else { "files" };
            parts.push(format!("{etc_count} /etc {noun}"));
        } else {
            parts.push("/etc".to_string());
        }
    }
    if parts.is_empty() {
        "system configuration".to_string()
    } else {
        parts.join(", ")
    }
}

fn format_diff_body(lines: &[String]) -> String {
    const MAX_DIFF_LINES: usize = 200;
    if lines.len() <= MAX_DIFF_LINES {
        lines.join("\n")
    } else {
        let mut truncated = lines[..MAX_DIFF_LINES].to_vec();
        truncated.push(format!("... and {} more", lines.len() - MAX_DIFF_LINES));
        truncated.join("\n")
    }
}

fn compute_reboot_diff(probe: &PlanHostProbe, toplevel: &ToplevelDrvInfo) -> (bool, Vec<String>) {
    let mut reasons = Vec::new();
    if is_component_changed(probe.current_kernel.as_deref(), toplevel.kernel.as_deref()) {
        reasons.push("~ kernel".to_string());
    }
    if is_component_changed(probe.current_initrd.as_deref(), toplevel.initrd.as_deref()) {
        reasons.push("~ initrd".to_string());
    }
    if is_component_changed(probe.current_modules.as_deref(), toplevel.modules.as_deref()) {
        reasons.push("~ kernel-modules".to_string());
    }
    if is_component_changed(
        probe.current_params.as_deref(),
        toplevel.kernel_params.as_deref(),
    ) {
        reasons.push("~ kernel-params".to_string());
    }
    (!reasons.is_empty(), reasons)
}

fn is_component_changed(current: Option<&str>, desired: Option<&str>) -> bool {
    match (current, desired) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    }
}

struct Level2Closures {
    built_closures: BTreeMap<String, BTreeMap<String, u64>>,
    built_sw_refs: BTreeMap<String, Vec<String>>,
    target_closures: BTreeMap<String, BTreeMap<String, u64>>,
    errors: BTreeMap<String, String>,
}

async fn collect_level2_closures(
    ctx: &OpsContext<'_>,
    hive_meta: &HiveMeta,
    ssh: &Arc<SshClient>,
    changed: &[ChangedHost],
    concurrency: usize,
) -> Level2Closures {
    let mut out = Level2Closures {
        built_closures: BTreeMap::new(),
        built_sw_refs: BTreeMap::new(),
        target_closures: BTreeMap::new(),
        errors: BTreeMap::new(),
    };

    let mut remote = Vec::new();
    let mut local = Vec::new();
    let mut need_target = Vec::new();

    for host in changed {
        match host.item.mode {
            BuildMode::RemoteBuilderAttic => {
                remote.push(host.item.clone());
                if host.probe.current_system.is_some() {
                    need_target.push(host.item.clone());
                }
            }
            BuildMode::LocalDirect => {
                local.push(host.item.clone());
                if host.probe.current_system.is_some() {
                    need_target.push(host.item.clone());
                }
            }
            BuildMode::BuildOnTarget => {}
        }
    }

    if !remote.is_empty() {
        collect_remote_builder_closures(ctx, hive_meta, ssh, &remote, &mut out).await;
    }
    if !local.is_empty() {
        collect_local_closures(&local, concurrency, ctx.target.verbose > 0, &mut out).await;
    }
    if !need_target.is_empty() {
        collect_target_closures(ssh, &need_target, concurrency, &mut out).await;
    }

    out
}

async fn collect_remote_builder_closures(
    ctx: &OpsContext<'_>,
    hive_meta: &HiveMeta,
    ssh: &SshClient,
    items: &[BuildPlanItem],
    out: &mut Level2Closures,
) {
    let mut by_builder: BTreeMap<BuilderSpec, Vec<BuildPlanItem>> = BTreeMap::new();
    for item in items {
        match hive_meta
            .builder
            .as_ref()
            .and_then(|b| b.for_system(&item.system))
        {
            Some(spec) => by_builder.entry(spec.clone()).or_default().push(item.clone()),
            None => {
                out.errors.insert(
                    item.host.clone(),
                    BuildError::MissingBuilder {
                        host: item.host.clone(),
                        system: item.system.clone(),
                    }
                    .to_string(),
                );
            }
        }
    }

    for (spec, batch) in by_builder {
        let builder_target = match spec.to_ssh_target() {
            Ok(t) => t,
            Err(err) => {
                for item in &batch {
                    out.errors.insert(item.host.clone(), err.to_string());
                }
                continue;
            }
        };

        let drvs = dedup_strings(batch.iter().map(|i| i.drv_path.as_str()));
        let mut copy_args = vec![
            "copy".to_string(),
            "--derivation".to_string(),
            "--no-check-sigs".to_string(),
            "--to".to_string(),
            builder_target.ssh_ng_uri(),
        ];
        copy_args.extend(drvs.iter().cloned());
        let ssh_opts = builder_target.nix_ssh_opts(Some(ssh.control_dir()));
        if let Err(err) = run_local_nix("nix", &copy_args, Some(&ssh_opts), "diff drv copy").await {
            for item in &batch {
                out.errors.insert(item.host.clone(), err.to_string());
            }
            continue;
        }

        let realise_cmd = build::build_realise_cmd(&drvs, ctx.run_id, false);
        let realise_res = ssh
            .run(
                &builder_target,
                &realise_cmd,
                SshExecOpts {
                    mode: SshMode::Multiplexed,
                    timeout: None,
                    stream_logs: false,
                    privileged: false,
                },
            )
            .await;

        let built_outs = verify_remote_out_paths(ssh, &builder_target, &batch).await;
        let gc_cleanup = format!("rm -f /tmp/pluto-gcroot-{}-*", shell_quote(ctx.run_id));
        let _ = ssh
            .run(
                &builder_target,
                &gc_cleanup,
                SshExecOpts {
                    mode: SshMode::Multiplexed,
                    timeout: Some(Duration::from_secs(15)),
                    stream_logs: false,
                    privileged: false,
                },
            )
            .await;

        let realise_err = match &realise_res {
            Ok(r) if r.exit_code == 0 => None,
            Ok(r) => Some(r.stderr.trim().to_string()),
            Err(err) => Some(err.to_string()),
        };

        let verbose = ctx.target.verbose > 0;
        let mut unique_outs = BTreeSet::new();
        for item in &batch {
            if !built_outs.contains(&item.out_path) {
                let reason = realise_err
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|s| build::summarize_nix_build_error(s, verbose))
                    .unwrap_or_else(|| "build failed on builder".to_string());
                out.errors.insert(item.host.clone(), reason);
            } else {
                unique_outs.insert(item.out_path.clone());
            }
        }

        for out_path in unique_outs {
            let cmd = format!(
                "nix path-info --extra-experimental-features nix-command --json --recursive {}",
                shell_quote(&out_path)
            );
            match ssh
                .run(
                    &builder_target,
                    &cmd,
                    SshExecOpts {
                        mode: SshMode::Multiplexed,
                        timeout: Some(Duration::from_secs(60)),
                        stream_logs: false,
                        privileged: false,
                    },
                )
                .await
            {
                Ok(res) if res.exit_code == 0 => match parse_path_info_json(&res.stdout) {
                    Ok(map) => {
                        out.built_closures.insert(out_path.clone(), map);
                    }
                    Err(err) => {
                        for item in batch.iter().filter(|i| i.out_path == out_path) {
                            out.errors.insert(item.host.clone(), err.clone());
                        }
                    }
                },
                Ok(res) => {
                    for item in batch.iter().filter(|i| i.out_path == out_path) {
                        out.errors
                            .insert(item.host.clone(), res.stderr.trim().to_string());
                    }
                }
                Err(err) => {
                    for item in batch.iter().filter(|i| i.out_path == out_path) {
                        out.errors.insert(item.host.clone(), err.to_string());
                    }
                }
            }

            let sw_cmd = format!(
                "SW=$(readlink -f {}/sw 2>/dev/null || true); [ -n \"$SW\" ] && nix-store -q --references \"$SW\" 2>/dev/null || true",
                shell_quote(&out_path)
            );
            if let Ok(sw_res) = ssh
                .run(
                    &builder_target,
                    &sw_cmd,
                    SshExecOpts {
                        mode: SshMode::Multiplexed,
                        timeout: Some(Duration::from_secs(20)),
                        stream_logs: false,
                        privileged: false,
                    },
                )
                .await
                && sw_res.exit_code == 0
            {
                let refs: Vec<String> = sw_res
                    .stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                out.built_sw_refs.insert(out_path, refs);
            }
        }
    }
}

async fn collect_local_closures(
    items: &[BuildPlanItem],
    concurrency: usize,
    verbose: bool,
    out: &mut Level2Closures,
) {
    let mut by_drv: BTreeMap<String, Vec<BuildPlanItem>> = BTreeMap::new();
    for item in items {
        by_drv
            .entry(item.drv_path.clone())
            .or_default()
            .push(item.clone());
    }

    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut tasks = JoinSet::new();
    for (drv_path, group) in by_drv {
        let sem = Arc::clone(&sem);
        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            let args = vec![
                "build".to_string(),
                "--no-link".to_string(),
                format!("{drv_path}^*"),
            ];
            let err = run_local_nix("nix", &args, None, "diff build")
                .await
                .err()
                .map(|e| match e {
                    BuildError::CommandFailed { stderr, .. } if !stderr.trim().is_empty() => {
                        build::summarize_nix_build_error(&stderr, verbose)
                    }
                    other => other.to_string(),
                });
            (group, err)
        });
    }

    let mut unique_outs = BTreeSet::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((group, err)) = joined {
            for item in group {
                if std::path::Path::new(&item.out_path).exists() {
                    unique_outs.insert(item.out_path);
                } else {
                    let reason = err
                        .clone()
                        .unwrap_or_else(|| "build failed".to_string());
                    out.errors.insert(item.host, reason);
                }
            }
        }
    }

    for out_path in unique_outs {
        let args = vec![
            "path-info".to_string(),
            "--json".to_string(),
            "--recursive".to_string(),
            out_path.clone(),
        ];
        match run_local_stdout("nix", &args, None, "local path-info").await {
            Ok(stdout) => match parse_path_info_json(&stdout) {
                Ok(map) => {
                    out.built_closures.insert(out_path.clone(), map);
                }
                Err(err) => {
                    for item in items.iter().filter(|i| i.out_path == out_path) {
                        out.errors.insert(item.host.clone(), err.clone());
                    }
                }
            },
            Err(err) => {
                for item in items.iter().filter(|i| i.out_path == out_path) {
                    out.errors.insert(item.host.clone(), err.to_string());
                }
            }
        }

        if let Ok(sw_target) = std::fs::canonicalize(format!("{out_path}/sw")) {
            let sw_args = vec![
                "-q".to_string(),
                "--references".to_string(),
                sw_target.to_string_lossy().into_owned(),
            ];
            if let Ok(sw_stdout) =
                run_local_stdout("nix-store", &sw_args, None, "local sw refs").await
            {
                let refs = sw_stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                out.built_sw_refs.insert(out_path, refs);
            }
        }
    }
}

async fn collect_target_closures(
    ssh: &Arc<SshClient>,
    items: &[BuildPlanItem],
    concurrency: usize,
    out: &mut Level2Closures,
) {
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut tasks = JoinSet::new();

    for item in items.iter().cloned() {
        let ssh = Arc::clone(ssh);
        let sem = Arc::clone(&sem);
        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            let cmd = "nix path-info --extra-experimental-features nix-command --json --recursive /run/current-system";
            let res = ssh
                .run(
                    &item.target,
                    cmd,
                    SshExecOpts {
                        mode: SshMode::Multiplexed,
                        timeout: Some(Duration::from_secs(60)),
                        stream_logs: false,
                        privileged: false,
                    },
                )
                .await;
            let parsed = match res {
                Ok(r) if r.exit_code == 0 => parse_path_info_json(&r.stdout),
                Ok(r) => Err(r.stderr.trim().to_string()),
                Err(e) => Err(e.to_string()),
            };
            (item.host, parsed)
        });
    }

    while let Some(res) = tasks.join_next().await {
        match res {
            Ok((host, Ok(map))) => {
                out.target_closures.insert(host, map);
            }
            Ok((host, Err(err))) => {
                out.errors.entry(host).or_insert(err);
            }
            Err(_) => {}
        }
    }
}

/// Parses `nix path-info --json --recursive` across Nix array, versioned map, and path-keyed map schemas.
pub fn parse_path_info_json(raw: &str) -> Result<BTreeMap<String, u64>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid path-info JSON: {e}"))?;
    let mut result = BTreeMap::new();

    if let Some(arr) = val.as_array() {
        for item in arr {
            if let Some(path) = item.get("path").and_then(|v| v.as_str()) {
                let size = item.get("narSize").and_then(|v| v.as_u64()).unwrap_or(0);
                result.insert(normalize_store_path(path), size);
            }
        }
        return Ok(result);
    }

    if let Some(obj) = val.as_object() {
        let map = obj
            .get("info")
            .and_then(|v| v.as_object())
            .unwrap_or(obj);
        for (path, entry) in map {
            if let Some(size) = entry.get("narSize").and_then(|v| v.as_u64()) {
                result.insert(normalize_store_path(path), size);
            }
        }
        return Ok(result);
    }

    Err("unexpected JSON shape from nix path-info".to_string())
}

fn normalize_store_path(raw: &str) -> String {
    if raw.starts_with('/') {
        raw.to_string()
    } else {
        format!("/nix/store/{raw}")
    }
}

/// Splits a Nix store path into `(package_name, version)` while stripping output suffixes.
pub fn split_store_name(store_path: &str) -> (String, String) {
    let base = store_path.rsplit('/').next().unwrap_or(store_path);
    let rest = match base.split_once('-') {
        Some((hash, after)) if hash.len() == 32 => after,
        _ => base,
    };
    let trimmed = strip_output_suffix(rest);
    for (idx, _) in trimmed.match_indices('-') {
        let after = &trimmed[idx + 1..];
        if after.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return (trimmed[..idx].to_string(), after.to_string());
        }
    }
    (trimmed.to_string(), String::new())
}

fn strip_output_suffix(name: &str) -> &str {
    const SUFFIXES: &[&str] = &[
        "-bin", "-man", "-info", "-doc", "-dev", "-lib", "-out", "-data", "-debug", "-static",
        "-pam",
    ];
    for suffix in SUFFIXES {
        if let Some(stripped) = name.strip_suffix(suffix) {
            return stripped;
        }
    }
    name
}

struct PackageSetDiff {
    added: usize,
    removed: usize,
    changed: usize,
    lines: Vec<String>,
}

fn diff_sw_entries(old_paths: &[String], new_entries: &[SwPathEntry]) -> PackageSetDiff {
    let old_map = group_pkg_versions(old_paths.iter().map(String::as_str));
    let filtered_new: Vec<&str> = new_entries
        .iter()
        .filter(|entry| !is_shadowed_low_prio_wrapper(entry, &old_map))
        .map(|entry| entry.path.as_str())
        .collect();
    compute_pkg_diff(old_paths.iter().map(String::as_str), filtered_new.into_iter())
}

fn is_shadowed_low_prio_wrapper(
    entry: &SwPathEntry,
    old_map: &BTreeMap<String, BTreeSet<String>>,
) -> bool {
    if entry.priority < 10 {
        return false;
    }
    let (name, ver) = split_store_name(&entry.path);
    if old_map.contains_key(&name) {
        return false;
    }
    // Low-priority split wrappers such as `getconf-glibc-2.44-57` (prio 13) can be shadowed
    // out of `buildEnv` when the base package (`glibc 2.44-57`) already provides the binary.
    if let Some((_, base_pkg)) = name.rsplit_once('-')
        && let Some(base_vers) = old_map.get(base_pkg)
        && base_vers.contains(&ver)
    {
        return true;
    }
    false
}

/// Diffs two sets of store paths by package name and version.
pub fn diff_package_sets(old_paths: &[String], new_paths: &[String]) -> ClosureDiff {
    let pkg_diff = compute_pkg_diff(
        old_paths.iter().map(String::as_str),
        new_paths.iter().map(String::as_str),
    );
    ClosureDiff {
        added_pkgs: pkg_diff.added,
        removed_pkgs: pkg_diff.removed,
        changed_pkgs: pkg_diff.changed,
        added_bytes: 0,
        removed_bytes: 0,
        net_delta_bytes: 0,
        lines: pkg_diff.lines,
    }
}

/// Diffs two store closure size maps (`path -> narSize`), returning package deltas and NAR byte deltas.
pub fn diff_closures(
    current: &BTreeMap<String, u64>,
    desired: &BTreeMap<String, u64>,
) -> ClosureDiff {
    let added_bytes: u64 = desired
        .iter()
        .filter(|(p, _)| !current.contains_key(*p))
        .map(|(_, s)| *s)
        .sum();
    let removed_bytes: u64 = current
        .iter()
        .filter(|(p, _)| !desired.contains_key(*p))
        .map(|(_, s)| *s)
        .sum();
    let net_delta_bytes = added_bytes as i64 - removed_bytes as i64;

    let pkg_diff = compute_pkg_diff(
        current.keys().map(String::as_str),
        desired.keys().map(String::as_str),
    );
    ClosureDiff {
        added_pkgs: pkg_diff.added,
        removed_pkgs: pkg_diff.removed,
        changed_pkgs: pkg_diff.changed,
        added_bytes,
        removed_bytes,
        net_delta_bytes,
        lines: pkg_diff.lines,
    }
}

fn compute_pkg_diff<'a>(
    old_iter: impl Iterator<Item = &'a str>,
    new_iter: impl Iterator<Item = &'a str>,
) -> PackageSetDiff {
    let old_map = group_pkg_versions(old_iter);
    let new_map = group_pkg_versions(new_iter);
    let mut all_names: BTreeSet<&str> = BTreeSet::new();
    for k in old_map.keys() {
        all_names.insert(k.as_str());
    }
    for k in new_map.keys() {
        all_names.insert(k.as_str());
    }

    let mut added_lines = Vec::new();
    let mut changed_lines = Vec::new();
    let mut removed_lines = Vec::new();

    for name in all_names {
        let old_v = old_map.get(name);
        let new_v = new_map.get(name);
        match (old_v, new_v) {
            (None, Some(nv)) => added_lines.push(format_pkg_entry('+', name, nv)),
            (Some(ov), None) => removed_lines.push(format_pkg_entry('-', name, ov)),
            (Some(ov), Some(nv)) if ov != nv => {
                changed_lines.push(format!(
                    "~ {name} {} -> {}",
                    format_versions(ov),
                    format_versions(nv)
                ));
            }
            _ => {}
        }
    }

    let added = added_lines.len();
    let changed = changed_lines.len();
    let removed = removed_lines.len();
    let mut lines = added_lines;
    lines.extend(changed_lines);
    lines.extend(removed_lines);

    PackageSetDiff {
        added,
        removed,
        changed,
        lines,
    }
}

fn format_pkg_entry(sign: char, name: &str, versions: &BTreeSet<String>) -> String {
    let ver = format_versions(versions);
    if ver.is_empty() {
        format!("{sign} {name}")
    } else {
        format!("{sign} {name} {ver}")
    }
}

fn group_pkg_versions<'a>(iter: impl Iterator<Item = &'a str>) -> BTreeMap<String, BTreeSet<String>> {
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for path in iter {
        let (name, ver) = split_store_name(path);
        map.entry(name).or_default().insert(ver);
    }
    map
}

fn format_versions(versions: &BTreeSet<String>) -> String {
    let non_empty: Vec<&str> = versions
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty.is_empty() {
        String::new()
    } else {
        non_empty.join(", ")
    }
}

fn format_bytes_unsigned(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_bytes_signed(delta: i64) -> String {
    let sign = if delta >= 0 { "+" } else { "-" };
    format!("{sign}{}", format_bytes_unsigned(delta.unsigned_abs()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_plan_probe_output() {
        let raw = concat!(
            "CURRENT_SYSTEM=/nix/store/sys-1\n",
            "CURRENT_KERNEL=/nix/store/k-1/bzImage\n",
            "CURRENT_INITRD=/nix/store/i-1/initrd\n",
            "CURRENT_MODULES=/nix/store/m-1\n",
            "CURRENT_PARAMS=root=fstab loglevel=4\n",
            "CURRENT_ETC=/nix/store/etc-1/etc\n",
            "CURRENT_SW=/nix/store/sw-1\n",
            "SW_REFS_BEGIN\n",
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.5.0-bin\n",
            "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-bash-5.2\n",
            "SW_REFS_END\n",
            "ETC_LINKS_BEGIN\n",
            "pluto-marker\t/nix/store/0fmlh01c1lr0x8663c5mjbdqhs402q9r-etc-pluto-marker\n",
            "ETC_LINKS_END\n",
        );
        let probe = parse_plan_probe(raw);
        assert_eq!(probe.current_system.as_deref(), Some("/nix/store/sys-1"));
        assert_eq!(probe.current_params.as_deref(), Some("root=fstab loglevel=4"));
        assert_eq!(probe.current_etc.as_deref(), Some("/nix/store/etc-1/etc"));
        assert_eq!(probe.sw_refs.len(), 2);
        assert_eq!(
            probe.etc_links.get("pluto-marker").map(String::as_str),
            Some("/nix/store/0fmlh01c1lr0x8663c5mjbdqhs402q9r-etc-pluto-marker")
        );
    }

    #[test]
    fn parses_toplevel_drv_json_and_legacy_formats() {
        let modern = json!({
            "env": {
                "__json": serde_json::to_string(&json!({
                    "kernelParams": ["root=fstab", "quiet"],
                    "buildCommand": "ln -s /nix/store/etc-new/etc $out/etc\nln -s /nix/store/sw-new $out/sw\nln -s /nix/store/k-new/bzImage $out/kernel\nln -s /nix/store/m-new $out/kernel-modules\nln -s /nix/store/i-new/initrd $out/initrd\n"
                })).unwrap()
            },
            "inputDrvs": {
                "/nix/store/abc-system-path.drv": { "outputs": ["out"] },
                "/nix/store/def-etc.drv": { "outputs": ["out"] }
            }
        });
        let info = parse_toplevel_drv(&modern);
        assert_eq!(info.etc_path.as_deref(), Some("/nix/store/etc-new/etc"));
        assert_eq!(info.sw_path.as_deref(), Some("/nix/store/sw-new"));
        assert_eq!(info.kernel.as_deref(), Some("/nix/store/k-new/bzImage"));
        assert_eq!(info.modules.as_deref(), Some("/nix/store/m-new"));
        assert_eq!(info.initrd.as_deref(), Some("/nix/store/i-new/initrd"));
        assert_eq!(info.kernel_params.as_deref(), Some("root=fstab quiet"));
        assert_eq!(
            info.system_path_drv.as_deref(),
            Some("/nix/store/abc-system-path.drv")
        );
        assert_eq!(info.etc_drv.as_deref(), Some("/nix/store/def-etc.drv"));

        let legacy = json!({
            "env": {
                "kernelParams": "loglevel=4",
                "buildCommand": "ln -s /nix/store/etc-old/etc $out/etc"
            },
            "inputDrvs": {}
        });
        let leg = parse_toplevel_drv(&legacy);
        assert_eq!(leg.etc_path.as_deref(), Some("/nix/store/etc-old/etc"));
        assert_eq!(leg.kernel_params.as_deref(), Some("loglevel=4"));
    }

    #[test]
    fn parses_system_path_drv_outputs_and_splits_store_names() {
        let drv = json!({
            "env": {
                "__json": serde_json::to_string(&json!({
                    "chosenOutputs": [
                        { "paths": ["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.23.0-bin", "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-curl-8.23.0-man"], "priority": 5 },
                        { "paths": ["/nix/store/cccccccccccccccccccccccccccccccc-kexec-tools-2.0.32"], "priority": 5 }
                    ]
                })).unwrap()
            }
        });
        let paths = parse_system_path_drv(&drv);
        assert_eq!(paths.len(), 3);
        assert_eq!(
            split_store_name("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.23.0-bin"),
            ("curl".to_string(), "8.23.0".to_string())
        );
        assert_eq!(
            split_store_name("/nix/store/cccccccccccccccccccccccccccccccc-kexec-tools-2.0.32"),
            ("kexec-tools".to_string(), "2.0.32".to_string())
        );
    }

    #[test]
    fn ignores_shadowed_low_prio_wrappers_and_diffs_exact_etc_files() {
        let old_refs = vec![
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-glibc-2.44-57-bin".to_string(),
        ];
        let new_entries = vec![
            SwPathEntry {
                path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-glibc-2.44-57-bin".to_string(),
                priority: 5,
            },
            SwPathEntry {
                path: "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-getconf-glibc-2.44-57".to_string(),
                priority: 13,
            },
            SwPathEntry {
                path: "/nix/store/cccccccccccccccccccccccccccccccc-jq-1.8.2-bin".to_string(),
                priority: 5,
            },
        ];
        let pkg = diff_sw_entries(&old_refs, &new_entries);
        assert_eq!(pkg.lines, vec!["+ jq 1.8.2"]);

        let etc_drv = json!({
            "env": {
                "buildCommand": concat!(
                    "makeEtcEntry /nix/store/new-marker pluto-marker symlink +0 +0\n",
                    "makeEtcEntry /nix/store/same-hosts hosts symlink +0 +0\n",
                    "makeEtcEntry '/nix/store/tmpfiles/*' tmpfiles.d symlink +0 +0\n"
                )
            }
        });
        let parsed_etc = parse_etc_drv(&etc_drv);
        let current_links = BTreeMap::from([
            ("pluto-marker".to_string(), "/nix/store/old-marker".to_string()),
            ("hosts".to_string(), "/nix/store/same-hosts".to_string()),
            ("tmpfiles.d/nixos.conf".to_string(), "/nix/store/tmpfiles/nixos.conf".to_string()),
        ]);
        let etc_diff = compute_etc_diff_lines(true, &current_links, Some(&parsed_etc));
        assert_eq!(etc_diff, vec!["~ /etc/pluto-marker"]);
    }

    #[test]
    fn parses_all_three_path_info_json_formats() {
        let fmt1 = r#"[{"path":"/nix/store/aaa-jq-1.7","narSize":1024}]"#;
        let fmt2 = r#"{"version":2,"info":{"/nix/store/aaa-jq-1.7":{"narSize":1024}}}"#;
        let fmt3 = r#"{"/nix/store/aaa-jq-1.7":{"narSize":1024}}"#;

        for raw in [fmt1, fmt2, fmt3] {
            let map = parse_path_info_json(raw).unwrap();
            assert_eq!(map.get("/nix/store/aaa-jq-1.7"), Some(&1024));
        }
    }

    #[test]
    fn diffs_packages_and_closures_with_byte_deltas() {
        let old = BTreeMap::from([
            (
                "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.5.0-bin".to_string(),
                1_000,
            ),
            (
                "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-oldpkg-1.0".to_string(),
                500,
            ),
        ]);
        let new = BTreeMap::from([
            (
                "/nix/store/cccccccccccccccccccccccccccccccc-curl-8.6.0-bin".to_string(),
                1_200,
            ),
            (
                "/nix/store/dddddddddddddddddddddddddddddddd-jq-1.7".to_string(),
                2_000,
            ),
        ]);

        let diff = diff_closures(&old, &new);
        assert_eq!(diff.added_pkgs, 1);
        assert_eq!(diff.removed_pkgs, 1);
        assert_eq!(diff.changed_pkgs, 1);
        assert_eq!(diff.added_bytes, 3_200);
        assert_eq!(diff.removed_bytes, 1_500);
        assert_eq!(diff.net_delta_bytes, 1_700);
        assert!(diff.lines.contains(&"+ jq 1.7".to_string()));
        assert!(diff.lines.contains(&"- oldpkg 1.0".to_string()));
        assert!(diff.lines.contains(&"~ curl 8.5.0 -> 8.6.0".to_string()));
    }
}
