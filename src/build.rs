use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use snafu::ResultExt;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::cli::TargetArgs;
use crate::config::{BuilderSpec, HiveMeta, NodeMeta};
use crate::error::BuildError;
use crate::error::build::SpawnSnafu;
use crate::events::{EventSender, HostPhase, LogStream, PlutoEvent};
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget, shell_quote};

/// Closure build and distribution strategy for a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildMode {
    RemoteBuilderAttic,
    BuildOnTarget,
    LocalDirect,
}

impl BuildMode {
    /// Resolves the effective build mode from CLI overrides, host metadata, and hive defaults.
    pub fn resolve(target: &TargetArgs, hive_meta: &HiveMeta, node: &NodeMeta) -> Self {
        if target.build_local {
            Self::LocalDirect
        } else if target.build_on_target {
            Self::BuildOnTarget
        } else if node.build_local == Some(true) {
            Self::LocalDirect
        } else if node.build_on_target {
            Self::BuildOnTarget
        } else if node.build_local != Some(false) && hive_meta.build_local == Some(true) {
            Self::LocalDirect
        } else {
            Self::RemoteBuilderAttic
        }
    }
}

/// Evaluated host derivation scheduled for building.
#[derive(Debug, Clone)]
pub struct BuildPlanItem {
    pub host: String,
    pub drv_path: String,
    pub out_path: String,
    pub system: String,
    pub mode: BuildMode,
    pub target: SshTarget,
}

/// Aggregated result of building all selected hosts before activation.
#[derive(Debug, Clone, Default)]
pub struct BuildOutcome {
    pub succeeded: Vec<String>,
    pub failed: BTreeMap<String, String>,
}

/// Shared execution context for the build phase.
pub struct BuildContext<'a> {
    pub hive_meta: &'a HiveMeta,
    pub ssh: Arc<SshClient>,
    pub events: &'a EventSender,
    pub run_id: &'a str,
    pub concurrency: usize,
    pub fail_fast: bool,
    pub verbose: bool,
}

/// Builds all planned host derivations before any activation begins.
pub async fn build_all(ctx: &BuildContext<'_>, items: &[BuildPlanItem]) -> BuildOutcome {
    let mut outcome = BuildOutcome::default();
    let mut remote_items = Vec::new();
    let mut target_items = Vec::new();
    let mut local_items = Vec::new();

    for item in items {
        match item.mode {
            BuildMode::RemoteBuilderAttic => remote_items.push(item.clone()),
            BuildMode::BuildOnTarget => target_items.push(item.clone()),
            BuildMode::LocalDirect => local_items.push(item.clone()),
        }
    }

    if !remote_items.is_empty() {
        run_remote_builder_batches(ctx, &remote_items, &mut outcome).await;
        if ctx.fail_fast && !outcome.failed.is_empty() {
            return outcome;
        }
    }

    if !target_items.is_empty() {
        run_on_target_builds(ctx, &target_items, &mut outcome).await;
        if ctx.fail_fast && !outcome.failed.is_empty() {
            return outcome;
        }
    }

    if !local_items.is_empty() {
        run_local_builds(ctx, &local_items, &mut outcome).await;
    }

    outcome
}

/// Transfers a built closure to a target host when required by `mode`.
pub async fn transfer_closure(
    mode: BuildMode,
    hive_meta: &HiveMeta,
    ssh: &SshClient,
    item: &BuildPlanItem,
    events: &EventSender,
) -> Result<(), BuildError> {
    match mode {
        BuildMode::BuildOnTarget => Ok(()),
        BuildMode::RemoteBuilderAttic => {
            let attic = hive_meta.attic.as_ref().ok_or_else(|| {
                BuildError::MissingAtticConfig {
                    host: item.host.clone(),
                }
            })?;
            let substituter = format!("{}/{}", attic.endpoint.trim_end_matches('/'), attic.cache);
            events.emit(PlutoEvent::HostPhase {
                host: item.host.clone(),
                phase: HostPhase::Pulling,
                detail: Some("from attic".to_string()),
            });
            let trusted_flag = attic
                .public_key
                .as_deref()
                .map(|pk| format!("--option extra-trusted-public-keys {} ", shell_quote(pk)))
                .unwrap_or_default();
            let gc_root = format!("/tmp/pluto-gcroot-{}-pull", item.host);
            let cmd = format!(
                "nix-store --realise --add-root {} --indirect --option extra-substituters {} {}{}",
                shell_quote(&gc_root),
                shell_quote(&substituter),
                trusted_flag,
                shell_quote(&item.out_path)
            );
            let opts = SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(600)),
                stream_logs: true,
                privileged: true,
            };
            let out = ssh.run_privileged(&item.target, &cmd, opts).await?;
            if out.exit_code != 0 {
                return Err(BuildError::CommandFailed {
                    program: "nix copy".to_string(),
                    context: format!("attic pull on {}", item.host),
                    code: out.exit_code,
                    stderr: out.stderr.trim().to_string(),
                });
            }
            Ok(())
        }
        BuildMode::LocalDirect => {
            events.emit(PlutoEvent::HostPhase {
                host: item.host.clone(),
                phase: HostPhase::Pulling,
                detail: Some("checking target store".to_string()),
            });
            let ssh_opts = item.target.nix_ssh_opts(Some(ssh.control_dir()));
            let args = vec![
                "copy".to_string(),
                "-v".to_string(),
                "--no-check-sigs".to_string(),
                "--to".to_string(),
                item.target.ssh_ng_uri(),
                item.out_path.clone(),
            ];
            let hosts = std::slice::from_ref(&item.host);
            let stream_ctx = LocalStreamCtx { events, hosts };
            run_local_nix_streaming("nix", &args, Some(&ssh_opts), &item.host, &stream_ctx).await
        }
    }
}

/// Fetches raw Nix build logs for a failed derivation on demand.
pub async fn fetch_build_log(
    mode: BuildMode,
    ssh: &SshClient,
    target: &SshTarget,
    builder_spec: Option<&BuilderSpec>,
    drv_path: &str,
) -> Result<String, BuildError> {
    match mode {
        BuildMode::LocalDirect => {
            run_local_capture(
                "nix",
                &[
                    "log".into(),
                    "--extra-experimental-features".into(),
                    "nix-command".into(),
                    drv_path.into(),
                ],
                None,
                &target.name,
            )
            .await
        }
        BuildMode::BuildOnTarget => {
            let cmd = format!(
                "nix log --extra-experimental-features nix-command {}",
                shell_quote(drv_path)
            );
            let opts = SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(30)),
                stream_logs: false,
                privileged: false,
            };
            let out = ssh.run(target, &cmd, opts).await?;
            Ok(combine_logs(&out.stdout, &out.stderr))
        }
        BuildMode::RemoteBuilderAttic => {
            let spec = builder_spec.ok_or_else(|| BuildError::MissingBuilder {
                host: target.name.clone(),
                system: String::new(),
            })?;
            let builder = spec.to_ssh_target()?;
            let cmd = format!(
                "nix log --extra-experimental-features nix-command {}",
                shell_quote(drv_path)
            );
            let opts = SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(30)),
                stream_logs: false,
                privileged: false,
            };
            let out = ssh.run(&builder, &cmd, opts).await?;
            Ok(combine_logs(&out.stdout, &out.stderr))
        }
    }
}

async fn run_remote_builder_batches(
    ctx: &BuildContext<'_>,
    items: &[BuildPlanItem],
    outcome: &mut BuildOutcome,
) {
    if ctx.hive_meta.builder.is_none() && ctx.hive_meta.attic.is_none() {
        for item in items {
            let err = BuildError::MissingBuildConfig {
                host: item.host.clone(),
            }
            .to_string();
            record_build_failure(ctx.events, outcome, &item.host, err);
        }
        return;
    }

    let mut by_builder: BTreeMap<BuilderSpec, Vec<BuildPlanItem>> = BTreeMap::new();
    for item in items {
        let Some(spec) = ctx
            .hive_meta
            .builder
            .as_ref()
            .and_then(|b| b.for_system(&item.system))
        else {
            let err = BuildError::MissingBuilder {
                host: item.host.clone(),
                system: item.system.clone(),
            }
            .to_string();
            record_build_failure(ctx.events, outcome, &item.host, err);
            continue;
        };

        if ctx.hive_meta.attic.is_none() {
            let err = BuildError::MissingAtticConfig {
                host: item.host.clone(),
            }
            .to_string();
            record_build_failure(ctx.events, outcome, &item.host, err);
            continue;
        }

        by_builder.entry(spec.clone()).or_default().push(item.clone());
    }

    let Some(attic) = &ctx.hive_meta.attic else {
        return;
    };

    for (spec, batch) in by_builder {
        if ctx.fail_fast && !outcome.failed.is_empty() {
            break;
        }
        run_single_builder_batch(ctx, &spec, &attic.cache, &batch, outcome).await;
    }
}

async fn run_single_builder_batch(
    ctx: &BuildContext<'_>,
    builder_spec: &BuilderSpec,
    cache_name: &str,
    batch: &[BuildPlanItem],
    outcome: &mut BuildOutcome,
) {
    let builder_target = match builder_spec.to_ssh_target() {
        Ok(t) => t,
        Err(err) => {
            for item in batch {
                record_build_failure(ctx.events, outcome, &item.host, err.to_string());
            }
            return;
        }
    };

    let batch_hosts: Vec<String> = batch.iter().map(|i| i.host.clone()).collect();
    for item in batch {
        ctx.events.emit(PlutoEvent::HostPhase {
            host: item.host.clone(),
            phase: HostPhase::Building,
            detail: Some("connecting to builder".to_string()),
        });
    }

    if let Err(err) = ctx
        .ssh
        .run(
            &builder_target,
            "true",
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(20)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await
    {
        for item in batch {
            record_build_failure(ctx.events, outcome, &item.host, err.to_string());
        }
        return;
    }

    for item in batch {
        ctx.events.emit(PlutoEvent::HostPhase {
            host: item.host.clone(),
            phase: HostPhase::Building,
            detail: Some("sending derivations to builder".to_string()),
        });
    }

    let drvs: Vec<String> = dedup_strings(batch.iter().map(|i| i.drv_path.as_str()));
    let mut copy_args = vec![
        "copy".to_string(),
        "-v".to_string(),
        "--derivation".to_string(),
        "--no-check-sigs".to_string(),
        "--to".to_string(),
        builder_target.ssh_ng_uri(),
    ];
    copy_args.extend(drvs.iter().cloned());
    let ssh_opts = builder_target.nix_ssh_opts(Some(ctx.ssh.control_dir()));
    let stream_ctx = LocalStreamCtx {
        events: ctx.events,
        hosts: &batch_hosts,
    };
    if let Err(err) =
        run_local_nix_streaming("nix", &copy_args, Some(&ssh_opts), "builder drv copy", &stream_ctx)
            .await
    {
        for item in batch {
            record_build_failure(ctx.events, outcome, &item.host, err.to_string());
        }
        return;
    }

    for item in batch {
        ctx.events.emit(PlutoEvent::HostPhase {
            host: item.host.clone(),
            phase: HostPhase::Building,
            detail: Some("building on builder".to_string()),
        });
    }

    let realise_cmd = build_realise_cmd(&drvs, ctx.run_id, ctx.fail_fast);
    let opts = SshExecOpts {
        mode: SshMode::Multiplexed,
        timeout: None,
        stream_logs: true,
        privileged: false,
    };
    let realise_out = ctx
        .ssh
        .run_broadcast(&builder_target, &realise_cmd, opts, &batch_hosts)
        .await;

    let built_outs = verify_remote_out_paths(&ctx.ssh, &builder_target, batch).await;
    let gc_cleanup = format!("rm -f /tmp/pluto-gcroot-{}-*", shell_quote(ctx.run_id));
    let _ = ctx
        .ssh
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

    let mut to_push = Vec::new();
    let raw_realise_err = match &realise_out {
        Ok(out) if out.exit_code == 0 => None,
        Ok(out) => Some(out.stderr.trim().to_string()),
        Err(err) => Some(err.to_string()),
    };

    for item in batch {
        if built_outs.contains(&item.out_path) {
            to_push.push(item.clone());
        } else {
            if let Some(raw) = raw_realise_err.as_deref() {
                emit_stderr_lines(ctx.events, &item.host, raw);
            }
            let reason = raw_realise_err
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| summarize_nix_build_error(s, ctx.verbose))
                .unwrap_or_else(|| "build failed on builder".to_string());
            record_build_failure(ctx.events, outcome, &item.host, reason);
        }
    }

    if to_push.is_empty() {
        return;
    }

    let push_hosts: Vec<String> = to_push.iter().map(|i| i.host.clone()).collect();
    for item in &to_push {
        ctx.events.emit(PlutoEvent::HostPhase {
            host: item.host.clone(),
            phase: HostPhase::Building,
            detail: Some("pushing to attic".to_string()),
        });
    }
    let push_outs: Vec<String> = dedup_strings(to_push.iter().map(|i| i.out_path.as_str()));
    let push_args: Vec<String> = push_outs.iter().map(|p| shell_quote(p)).collect();
    let push_cmd = format!(
        "attic push {} {}",
        shell_quote(cache_name),
        push_args.join(" ")
    );
    match ctx
        .ssh
        .run_broadcast(&builder_target, &push_cmd, opts, &push_hosts)
        .await
    {
        Ok(out) if out.exit_code == 0 => {
            for item in to_push {
                ctx.events.emit(PlutoEvent::HostPhase {
                    host: item.host.clone(),
                    phase: HostPhase::Built,
                    detail: None,
                });
                outcome.succeeded.push(item.host);
            }
        }
        Ok(out) => {
            let reason = format!("attic push failed: {}", out.stderr.trim());
            for item in to_push {
                record_build_failure(ctx.events, outcome, &item.host, reason.clone());
            }
        }
        Err(err) => {
            for item in to_push {
                record_build_failure(ctx.events, outcome, &item.host, err.to_string());
            }
        }
    }
}

async fn run_on_target_builds(
    ctx: &BuildContext<'_>,
    items: &[BuildPlanItem],
    outcome: &mut BuildOutcome,
) {
    let sem = Arc::new(Semaphore::new(ctx.concurrency.max(1)));
    let abort = Arc::new(AtomicBool::new(false));
    let mut tasks = JoinSet::new();

    for item in items.iter().cloned() {
        let sem = Arc::clone(&sem);
        let abort = Arc::clone(&abort);
        let ssh = Arc::clone(&ctx.ssh);
        let events = ctx.events.clone();
        let run_id = ctx.run_id.to_string();
        let fail_fast = ctx.fail_fast;
        let verbose = ctx.verbose;

        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            if fail_fast && abort.load(Ordering::Relaxed) {
                return (
                    item.host,
                    Err("aborted after prior build failure".to_string()),
                );
            }
            let res = build_single_on_target(&ssh, &item, &run_id, &events, verbose).await;
            if res.is_err() && fail_fast {
                abort.store(true, Ordering::Relaxed);
            }
            (item.host, res)
        });
    }

    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((host, Ok(()))) => outcome.succeeded.push(host),
            Ok((host, Err(err))) => record_build_failure(ctx.events, outcome, &host, err),
            Err(err) => record_build_failure(ctx.events, outcome, "unknown", err.to_string()),
        }
    }
}

async fn build_single_on_target(
    ssh: &SshClient,
    item: &BuildPlanItem,
    run_id: &str,
    events: &EventSender,
    verbose: bool,
) -> Result<(), String> {
    events.emit(PlutoEvent::HostPhase {
        host: item.host.clone(),
        phase: HostPhase::BuildingOnTarget,
        detail: Some("sending derivation".to_string()),
    });

    let _ = ssh
        .run(
            &item.target,
            "true",
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(20)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await
        .map_err(|e| e.to_string())?;

    let ssh_opts = item.target.nix_ssh_opts(Some(ssh.control_dir()));
    let copy_args = vec![
        "copy".to_string(),
        "-v".to_string(),
        "--derivation".to_string(),
        "--no-check-sigs".to_string(),
        "--to".to_string(),
        item.target.ssh_ng_uri(),
        item.drv_path.clone(),
    ];
    let hosts = std::slice::from_ref(&item.host);
    let stream_ctx = LocalStreamCtx { events, hosts };
    run_local_nix_streaming("nix", &copy_args, Some(&ssh_opts), &item.host, &stream_ctx)
        .await
        .map_err(|e| e.to_string())?;

    events.emit(PlutoEvent::HostPhase {
        host: item.host.clone(),
        phase: HostPhase::BuildingOnTarget,
        detail: Some("building on host".to_string()),
    });

    let realise_cmd = build_realise_cmd(std::slice::from_ref(&item.drv_path), run_id, true);
    let out = ssh
        .run(
            &item.target,
            &realise_cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: None,
                stream_logs: true,
                privileged: false,
            },
        )
        .await
        .map_err(|e| e.to_string())?;

    let gc_cleanup = format!("rm -f /tmp/pluto-gcroot-{}-*", shell_quote(run_id));
    let _ = ssh
        .run(
            &item.target,
            &gc_cleanup,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(15)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await;

    if out.exit_code != 0 {
        let raw = out.stderr.trim();
        if raw.is_empty() {
            return Err(format!("nix-store --realise exited with {}", out.exit_code));
        }
        emit_stderr_lines(events, &item.host, raw);
        return Err(summarize_nix_build_error(raw, verbose));
    }

    events.emit(PlutoEvent::HostPhase {
        host: item.host.clone(),
        phase: HostPhase::Built,
        detail: None,
    });
    Ok(())
}

async fn run_local_builds(
    ctx: &BuildContext<'_>,
    items: &[BuildPlanItem],
    outcome: &mut BuildOutcome,
) {
    let mut by_drv: BTreeMap<String, Vec<BuildPlanItem>> = BTreeMap::new();
    for item in items {
        ctx.events.emit(PlutoEvent::HostPhase {
            host: item.host.clone(),
            phase: HostPhase::Building,
            detail: None,
        });
        by_drv
            .entry(item.drv_path.clone())
            .or_default()
            .push(item.clone());
    }

    let sem = Arc::new(Semaphore::new(ctx.concurrency.max(1)));
    let abort = Arc::new(AtomicBool::new(false));
    let mut tasks = JoinSet::new();

    for (idx, (drv_path, group)) in by_drv.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
        let abort = Arc::clone(&abort);
        let events = ctx.events.clone();
        let run_id = ctx.run_id.to_string();
        let fail_fast = ctx.fail_fast;
        let verbose = ctx.verbose;

        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            if fail_fast && abort.load(Ordering::Relaxed) {
                return (
                    group,
                    Err("aborted after prior build failure".to_string()),
                );
            }
            let gc_root = format!("/tmp/pluto-gcroot-{run_id}-local-{idx}");
            let res = realise_single_local(&drv_path, &group, &gc_root, &events, verbose).await;
            if res.is_err() && fail_fast {
                abort.store(true, Ordering::Relaxed);
            }
            (group, res)
        });
    }

    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((group, Ok(()))) => {
                for item in group {
                    ctx.events.emit(PlutoEvent::HostPhase {
                        host: item.host.clone(),
                        phase: HostPhase::Built,
                        detail: None,
                    });
                    outcome.succeeded.push(item.host);
                }
            }
            Ok((group, Err(reason))) => {
                for item in group {
                    record_build_failure(ctx.events, outcome, &item.host, reason.clone());
                }
            }
            Err(err) => record_build_failure(ctx.events, outcome, "unknown", err.to_string()),
        }
    }
}

async fn realise_single_local(
    drv_path: &str,
    group: &[BuildPlanItem],
    gc_root: &str,
    events: &EventSender,
    verbose: bool,
) -> Result<(), String> {
    let args = vec![
        "--realise".to_string(),
        "--add-root".to_string(),
        gc_root.to_string(),
        "--indirect".to_string(),
        drv_path.to_string(),
    ];
    let group_hosts: Vec<String> = group.iter().map(|i| i.host.clone()).collect();
    let stream_ctx = LocalStreamCtx {
        events,
        hosts: &group_hosts,
    };
    let output = exec_local_streaming("nix-store", &args, None, &stream_ctx)
        .await
        .map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(gc_root);

    let all_exist = group.iter().all(|item| Path::new(&item.out_path).exists());
    if output.exit_code == 0 && all_exist {
        return Ok(());
    }

    let raw = enrich_nix_stderr(output.stderr.trim().to_string());
    if !raw.is_empty() {
        return Err(summarize_nix_build_error(&raw, verbose));
    }
    Err(format!("nix-store --realise exited with {}", output.exit_code))
}

fn emit_stderr_lines(events: &EventSender, host: &str, raw: &str) {
    for line in raw.lines() {
        events.emit_log(host, LogStream::Stderr, line);
    }
}

/// Extracts concise Nix error and hint lines unless `verbose` requests full stderr.
pub(crate) fn summarize_nix_build_error(raw: &str, verbose: bool) -> String {
    let trimmed = raw.trim();
    if verbose || trimmed.is_empty() {
        return trimmed.to_string();
    }

    let mut kept = Vec::new();
    let mut in_error_block = false;
    for line in trimmed.lines() {
        let starts_error = line.starts_with("error:");
        let starts_hint = line.starts_with("hint:");
        if starts_error || starts_hint {
            in_error_block = starts_error;
            kept.push(line);
        } else if in_error_block {
            if line.starts_with(' ') || line.starts_with('\t') {
                kept.push(line);
            } else {
                in_error_block = false;
            }
        }
    }

    if !kept.is_empty() {
        return kept.join("\n");
    }

    let non_empty: Vec<&str> = trimmed.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = non_empty.len().saturating_sub(10);
    non_empty[start..].join("\n")
}

/// Builds the remote `nix-store --realise` command with temporary indirect GC roots.
pub fn build_realise_cmd(drvs: &[String], run_id: &str, fail_fast: bool) -> String {
    let mut parts = vec!["nix-store".to_string(), "--realise".to_string()];
    if !fail_fast {
        parts.push("--keep-going".to_string());
    }
    let root = format!("/tmp/pluto-gcroot-{run_id}-root");
    parts.push("--add-root".to_string());
    parts.push(shell_quote(&root));
    parts.push("--indirect".to_string());
    for drv in drvs {
        parts.push(shell_quote(drv));
    }
    parts.join(" ")
}

pub(crate) async fn verify_remote_out_paths(
    ssh: &SshClient,
    target: &SshTarget,
    batch: &[BuildPlanItem],
) -> BTreeSet<String> {
    let checks: Vec<String> = batch
        .iter()
        .map(|i| {
            let q = shell_quote(&i.out_path);
            format!("[ -e {q} ] && printf '%s\\n' {q}")
        })
        .collect();
    let cmd = checks.join("; ");
    let Ok(out) = ssh
        .run(
            target,
            &cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(30)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await
    else {
        return BTreeSet::new();
    };
    out.stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

struct LocalStreamCtx<'a> {
    events: &'a EventSender,
    hosts: &'a [String],
}

struct StreamedOutput {
    exit_code: i32,
    stderr: String,
}

async fn run_local_nix_streaming(
    program: &str,
    args: &[String],
    nix_sshopts: Option<&str>,
    context: &str,
    stream_ctx: &LocalStreamCtx<'_>,
) -> Result<(), BuildError> {
    let output = exec_local_streaming(program, args, nix_sshopts, stream_ctx).await?;
    if output.exit_code != 0 {
        let stderr = enrich_nix_stderr(output.stderr.trim().to_string());
        return Err(BuildError::CommandFailed {
            program: program.to_string(),
            context: context.to_string(),
            code: output.exit_code,
            stderr,
        });
    }
    Ok(())
}

async fn exec_local_streaming(
    program: &str,
    args: &[String],
    nix_sshopts: Option<&str>,
    stream_ctx: &LocalStreamCtx<'_>,
) -> Result<StreamedOutput, BuildError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(opts) = nix_sshopts {
        cmd.env("NIX_SSHOPTS", opts);
    }

    let mut child = cmd.spawn().context(SpawnSnafu {
        program: program.to_string(),
    })?;
    let stdout = child.stdout.take().expect("stdout piped");
    let stderr = child.stderr.take().expect("stderr piped");

    let out_hosts = stream_ctx.hosts.to_vec();
    let err_hosts = out_hosts.clone();
    let out_events = stream_ctx.events.clone();
    let err_events = stream_ctx.events.clone();

    let out_task = tokio::spawn(async move {
        read_local_stream(stdout, out_hosts, LogStream::Stdout, out_events).await
    });
    let err_task = tokio::spawn(async move {
        read_local_stream(stderr, err_hosts, LogStream::Stderr, err_events).await
    });

    let status = child.wait().await.context(SpawnSnafu {
        program: program.to_string(),
    })?;
    let _ = out_task.await;
    let stderr_text = err_task
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();

    Ok(StreamedOutput {
        exit_code: status.code().unwrap_or(1),
        stderr: stderr_text,
    })
}

async fn read_local_stream<R: AsyncRead + Unpin>(
    reader: R,
    hosts: Vec<String>,
    stream: LogStream,
    events: EventSender,
) -> Result<String, std::io::Error> {
    let mut lines = BufReader::new(reader).lines();
    let mut collected = String::new();
    while let Some(line) = lines.next_line().await? {
        for host in &hosts {
            events.emit_log(host, stream, &line);
        }
        if !collected.is_empty() {
            collected.push('\n');
        }
        collected.push_str(&line);
    }
    Ok(collected)
}

pub(crate) async fn run_local_nix(
    program: &str,
    args: &[String],
    nix_sshopts: Option<&str>,
    context: &str,
) -> Result<(), BuildError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(opts) = nix_sshopts {
        cmd.env("NIX_SSHOPTS", opts);
    }

    let output = cmd.output().await.context(SpawnSnafu {
        program: program.to_string(),
    })?;
    if !output.status.success() {
        let stderr = enrich_nix_stderr(String::from_utf8_lossy(&output.stderr).trim().to_string());
        return Err(BuildError::CommandFailed {
            program: program.to_string(),
            context: context.to_string(),
            code: output.status.code().unwrap_or(1),
            stderr,
        });
    }
    Ok(())
}

fn enrich_nix_stderr(mut stderr: String) -> String {
    if stderr.contains("lacks a signature") || stderr.contains("is not trusted") {
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(
            "hint: add your SSH user to nix.settings.trusted-users on the target/builder (or connect as root)",
        );
    }
    stderr
}

pub(crate) async fn run_local_capture(
    program: &str,
    args: &[String],
    nix_sshopts: Option<&str>,
    context: &str,
) -> Result<String, BuildError> {
    let output = exec_local(program, args, nix_sshopts).await?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() && stdout.trim().is_empty() {
        return Err(BuildError::CommandFailed {
            program: program.to_string(),
            context: context.to_string(),
            code: output.status.code().unwrap_or(1),
            stderr: stderr.trim().to_string(),
        });
    }
    Ok(combine_logs(&stdout, &stderr))
}

pub(crate) async fn run_local_stdout(
    program: &str,
    args: &[String],
    nix_sshopts: Option<&str>,
    context: &str,
) -> Result<String, BuildError> {
    let output = exec_local(program, args, nix_sshopts).await?;
    if !output.status.success() {
        return Err(BuildError::CommandFailed {
            program: program.to_string(),
            context: context.to_string(),
            code: output.status.code().unwrap_or(1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn exec_local(
    program: &str,
    args: &[String],
    nix_sshopts: Option<&str>,
) -> Result<std::process::Output, BuildError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(opts) = nix_sshopts {
        cmd.env("NIX_SSHOPTS", opts);
    }
    cmd.output().await.context(SpawnSnafu {
        program: program.to_string(),
    })
}

fn combine_logs(stdout: &str, stderr: &str) -> String {
    match (stdout.trim().is_empty(), stderr.trim().is_empty()) {
        (false, true) => stdout.to_string(),
        (true, false) => stderr.to_string(),
        (false, false) => format!("{stdout}\n{stderr}"),
        (true, true) => String::new(),
    }
}

pub(crate) fn dedup_strings<'a>(iter: impl Iterator<Item = &'a str>) -> Vec<String> {
    let set: BTreeSet<&'a str> = iter.collect();
    set.into_iter().map(ToOwned::to_owned).collect()
}

fn record_build_failure(
    events: &EventSender,
    outcome: &mut BuildOutcome,
    host: &str,
    reason: String,
) {
    events.emit(PlutoEvent::HostPhase {
        host: host.to_string(),
        phase: HostPhase::Failed,
        detail: Some(reason.clone()),
    });
    outcome.failed.insert(host.to_string(), reason);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuditHiveConfig, MagicRollbackConfig, NodeAuditConfig, RolloutConfig};

    fn sample_hive(build_local: Option<bool>) -> HiveMeta {
        HiveMeta {
            name: "test".to_string(),
            builder: None,
            attic: None,
            build_local,
            audit: AuditHiveConfig::default(),
            rollout: RolloutConfig {
                concurrency: 4,
                canary: 1,
                max_failures: Some(0),
            },
        }
    }

    fn sample_node(build_local: Option<bool>, build_on_target: bool) -> NodeMeta {
        NodeMeta {
            enable: true,
            host: "10.100.0.241".to_string(),
            user: None,
            port: None,
            proxy_jump: None,
            ssh_opts: Vec::new(),
            tags: Vec::new(),
            wave: 0,
            build_local,
            build_on_target,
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
        }
    }

    #[test]
    fn resolves_build_mode_with_cli_host_and_hive_precedence() {
        let default_hive = sample_hive(None);
        let local_hive = sample_hive(Some(true));
        let mut target = TargetArgs::default();

        assert_eq!(
            BuildMode::resolve(&target, &default_hive, &sample_node(None, false)),
            BuildMode::RemoteBuilderAttic
        );
        assert_eq!(
            BuildMode::resolve(&target, &default_hive, &sample_node(None, true)),
            BuildMode::BuildOnTarget
        );
        assert_eq!(
            BuildMode::resolve(&target, &default_hive, &sample_node(Some(true), false)),
            BuildMode::LocalDirect
        );

        assert_eq!(
            BuildMode::resolve(&target, &local_hive, &sample_node(None, false)),
            BuildMode::LocalDirect
        );
        assert_eq!(
            BuildMode::resolve(&target, &local_hive, &sample_node(Some(false), false)),
            BuildMode::RemoteBuilderAttic
        );
        assert_eq!(
            BuildMode::resolve(&target, &local_hive, &sample_node(None, true)),
            BuildMode::BuildOnTarget
        );

        target.build_on_target = true;
        assert_eq!(
            BuildMode::resolve(&target, &local_hive, &sample_node(Some(true), false)),
            BuildMode::BuildOnTarget
        );

        target.build_local = true;
        assert_eq!(
            BuildMode::resolve(&target, &default_hive, &sample_node(Some(false), true)),
            BuildMode::LocalDirect
        );
    }

    #[test]
    fn adds_trusted_users_hint_on_unsigned_copy_error() {
        let enriched = enrich_nix_stderr(
            "error: cannot add path '/nix/store/x' because it lacks a signature".into(),
        );
        assert!(enriched.contains("nix.settings.trusted-users"));
    }

    #[test]
    fn summarizes_noisy_nix_build_stderr_unless_verbose() {
        let noisy = "\
warning: you did not specify '--add-root'; the result might be removed by the garbage collector
these 2 derivations will be built:
  /nix/store/a.drv
  /nix/store/b.drv
Failed to find a machine for remote build!
derivation: a.drv
required (system, features): (riscv64-linux, [])
2 available machines:
(systems, maxjobs, supportedFeatures, mandatoryFeatures)
([aarch64-linux], 1, [], [])
error: a 'riscv64-linux' with features {} is required to build '/nix/store/a.drv', but I am a 'aarch64-darwin'
";
        let compact = summarize_nix_build_error(noisy, false);
        assert!(!compact.contains("Failed to find a machine"));
        assert!(!compact.contains("--add-root"));
        assert_eq!(
            compact,
            "error: a 'riscv64-linux' with features {} is required to build '/nix/store/a.drv', but I am a 'aarch64-darwin'"
        );

        let full = summarize_nix_build_error(noisy, true);
        assert!(full.contains("Failed to find a machine"));

        let build_fail = "\
copying path '/nix/store/x' from 'https://cache.nixos.org'...
building '/nix/store/foo.drv'...
error: builder for '/nix/store/foo.drv' failed with exit code 1;
       last 2 log lines:
       > gcc: error: missing.c
       For full logs, run 'nix log /nix/store/foo.drv'.
error: 1 dependencies of derivation '/nix/store/sys.drv' failed to build
";
        let compact_fail = summarize_nix_build_error(build_fail, false);
        assert!(!compact_fail.contains("copying path"));
        assert!(compact_fail.contains("gcc: error: missing.c"));
        assert!(compact_fail.contains("1 dependencies of derivation"));
    }

    #[test]
    fn builds_realise_command_with_keep_going_default() {
        let drvs = vec!["/nix/store/a.drv".to_string(), "/nix/store/b.drv".to_string()];
        let keep = build_realise_cmd(&drvs, "run-1", false);
        assert!(keep.contains("--keep-going"));
        assert!(keep.contains("--add-root '/tmp/pluto-gcroot-run-1-root' --indirect"));
        assert!(keep.contains("'/nix/store/a.drv' '/nix/store/b.drv'"));

        let fast = build_realise_cmd(&drvs, "run-1", true);
        assert!(!fast.contains("--keep-going"));
    }
}
