use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::activate::{self, ActivateRequest, ActivateStatus};
use crate::cli::{ApplyAction, RollbackArgs};
use crate::error::{ActivateError, PlutoError};
use crate::events::{DeployMode, HostPhase, LockInfo, PlutoEvent};
use crate::ops::apply::current_engineer;
use crate::ops::{OpsContext, resolve_git_rev};
use crate::selector::HostSelector;
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget};

/// Runs `pluto rollback` across selected hosts using locks and health verification.
pub async fn run_rollback(
    ctx: &OpsContext<'_>,
    flake_ref: &str,
    args: &RollbackArgs,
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
        mode: DeployMode::Rollback,
    });

    for &(name, meta) in &selected {
        ctx.events.emit(PlutoEvent::HostDiscovered {
            host: name.to_string(),
            wave: meta.wave,
            arch: meta.system.clone(),
            build_on_target: meta.build_on_target,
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
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut tasks = JoinSet::new();

    let lock_info = LockInfo {
        engineer: current_engineer(),
        git_rev,
        run_id: ctx.run_id.to_string(),
        started_at: Utc::now(),
    };

    for &(name, meta) in &selected {
        let ssh = Arc::clone(&ssh);
        let sem = Arc::clone(&sem);
        let events = ctx.events.clone();
        let target = SshTarget::from_node(name, meta);
        let meta = meta.clone();
        let lock_info = lock_info.clone();
        let run_id = ctx.run_id.to_string();
        let requested_gen = args.generation;

        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            let gen_path = match resolve_target_generation(&ssh, &target, requested_gen).await {
                Ok(p) => p,
                Err(err) => {
                    events.emit(PlutoEvent::HostPhase {
                        host: target.name.clone(),
                        phase: HostPhase::Failed,
                        detail: Some(err.to_string()),
                    });
                    return Err(err);
                }
            };

            let req = ActivateRequest {
                host_name: target.name.clone(),
                target,
                new_system: gen_path,
                action: ApplyAction::Switch,
                rollback_cfg: meta.magic_rollback,
                no_rollback: false,
                watch_units: meta.watch_units,
                checks: meta.checks,
                lock_info,
                run_id,
            };
            activate::activate_host(&ssh, &req, &events).await
        });
    }

    let mut failures = 0usize;
    let mut lock_err = None;
    while let Some(res) = tasks.join_next().await {
        match res {
            Ok(Ok(outcome)) if outcome.status == ActivateStatus::Committed => {}
            Ok(Ok(_)) => failures += 1,
            Ok(Err(err @ ActivateError::LockHeld { .. })) => {
                failures += 1;
                if lock_err.is_none() {
                    lock_err = Some(err);
                }
            }
            Ok(Err(_)) | Err(_) => failures += 1,
        }
    }

    if let Some(err) = lock_err
        && failures == 1
    {
        ctx.events.emit(PlutoEvent::RunFinished {
            exit_code: 3,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        return Err(err.into());
    }

    let exit_code = if failures == 0 { 0 } else { 1 };
    ctx.events.emit(PlutoEvent::RunFinished {
        exit_code,
        duration_ms: started.elapsed().as_millis() as u64,
    });

    if failures > 0 {
        return Err(PlutoError::HostFailures { count: failures });
    }
    Ok(())
}

async fn resolve_target_generation(
    ssh: &SshClient,
    target: &SshTarget,
    requested: Option<u64>,
) -> Result<String, ActivateError> {
    let cmd = "echo \"CURRENT_SYSTEM=$(readlink -f /run/current-system 2>/dev/null || true)\"; \
               echo \"PROFILE_LINK=$(readlink /nix/var/nix/profiles/system 2>/dev/null || true)\"; \
               for p in /nix/var/nix/profiles/system-*-link; do \
                 [ -e \"$p\" ] && printf '%s\\t%s\\n' \"$p\" \"$(readlink -f \"$p\")\"; \
               done";

    let out = ssh
        .run(
            target,
            cmd,
            SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(20)),
                stream_logs: false,
                privileged: false,
            },
        )
        .await?;

    if out.exit_code != 0 {
        return Err(ActivateError::GenerationNotFound {
            host: target.name.clone(),
            detail: format!("probe exited with {}", out.exit_code),
        });
    }

    let mut current_system = String::new();
    let mut current_gen = None;
    let mut gens = Vec::new();

    for line in out.stdout.lines() {
        if let Some(v) = line.strip_prefix("CURRENT_SYSTEM=") {
            current_system = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("PROFILE_LINK=") {
            current_gen = parse_gen_from_path(v.trim());
        } else if let Some((link, resolved)) = line.split_once('\t')
            && let Some(num) = parse_gen_from_path(link)
        {
            gens.push((num, resolved.trim().to_string()));
        }
    }

    select_target_generation(&target.name, &gens, current_gen, &current_system, requested)
}

/// Selects the target generation store path for `--generation N` or the previous generation.
pub fn select_target_generation(
    host: &str,
    gens: &[(u64, String)],
    current_gen: Option<u64>,
    current_system: &str,
    requested: Option<u64>,
) -> Result<String, ActivateError> {
    if let Some(n) = requested {
        return gens
            .iter()
            .find(|(num, _)| *num == n)
            .map(|(_, path)| path.clone())
            .ok_or_else(|| ActivateError::GenerationNotFound {
                host: host.to_string(),
                detail: format!("generation {n} not found"),
            });
    }

    let mut sorted = gens.to_vec();
    sorted.sort_by_key(|(num, _)| *num);

    let prev = sorted.into_iter().rev().find(|(num, path)| {
        let gen_ok = current_gen.is_none_or(|cur| *num < cur);
        gen_ok && path != current_system
    });

    prev.map(|(_, path)| path)
        .ok_or_else(|| ActivateError::GenerationNotFound {
            host: host.to_string(),
            detail: "no previous generation found".to_string(),
        })
}

fn parse_gen_from_path(link: &str) -> Option<u64> {
    let base = link.rsplit('/').next().unwrap_or(link);
    base.strip_prefix("system-")?.strip_suffix("-link")?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_previous_and_explicit_generations() {
        let gens = vec![
            (1, "/nix/store/sys-1".to_string()),
            (2, "/nix/store/sys-2".to_string()),
            (3, "/nix/store/sys-3".to_string()),
        ];

        assert_eq!(
            select_target_generation("vm-01", &gens, Some(3), "/nix/store/sys-3", None).unwrap(),
            "/nix/store/sys-2"
        );
        assert_eq!(
            select_target_generation("vm-01", &gens, Some(3), "/nix/store/sys-3", Some(1)).unwrap(),
            "/nix/store/sys-1"
        );
        assert!(matches!(
            select_target_generation("vm-01", &gens, Some(1), "/nix/store/sys-1", None),
            Err(ActivateError::GenerationNotFound { .. })
        ));
        assert!(matches!(
            select_target_generation("vm-01", &gens, Some(3), "/nix/store/sys-3", Some(99)),
            Err(ActivateError::GenerationNotFound { .. })
        ));
    }
}
