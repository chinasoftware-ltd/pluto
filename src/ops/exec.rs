use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::cli::ExecArgs;
use crate::error::PlutoError;
use crate::events::{DeployMode, HostPhase, PlutoEvent};
use crate::ops::{OpsContext, resolve_git_rev};
use crate::selector::HostSelector;
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget, join_shell_args};

/// Executes an ad-hoc command concurrently across selected hosts.
pub async fn run_exec(
    ctx: &OpsContext<'_>,
    flake_ref: &str,
    args: &ExecArgs,
) -> Result<(), PlutoError> {
    let started = Instant::now();
    let selector = HostSelector::parse(&ctx.target.on, &ctx.target.wave)?;
    let hive_meta = ctx.evaluator.load_hive_meta(flake_ref).await?;
    let (_, node_meta) = ctx
        .evaluator
        .load_node_meta_for_selector(flake_ref, &selector)
        .await?;
    let selected = selector.filter(&node_meta);

    ctx.events.emit(PlutoEvent::RunStarted {
        run_id: ctx.run_id.to_string(),
        hive: hive_meta.name.clone(),
        git_rev: resolve_git_rev(flake_ref),
        mode: DeployMode::Exec,
    });

    for &(name, meta) in &selected {
        ctx.events.emit(PlutoEvent::HostDiscovered {
            host: name.to_string(),
            wave: meta.wave,
            arch: meta.system.clone(),
            build_on_target: meta.build_on_target,
        });
    }

    let remote_cmd = join_shell_args(&args.command);
    let concurrency = args
        .concurrency
        .unwrap_or(hive_meta.rollout.concurrency)
        .max(1);
    let timeout = args.timeout.map(Duration::from_secs);

    let ssh = Arc::new(SshClient::new(
        ctx.user_config.ssh.max_concurrent_auth,
        Some(ctx.events.clone()),
    )?);
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut tasks = JoinSet::new();

    for &(name, meta) in &selected {
        let ssh = Arc::clone(&ssh);
        let sem = Arc::clone(&sem);
        let events = ctx.events.clone();
        let target = SshTarget::from_node(name, meta);
        let cmd = remote_cmd.clone();
        let privileged = args.sudo;

        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            exec_one_host(&ssh, &target, &cmd, timeout, privileged, &events).await
        });
    }

    let mut failures = 0usize;
    while let Some(res) = tasks.join_next().await {
        match res {
            Ok(true) => {}
            Ok(false) | Err(_) => failures += 1,
        }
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

async fn exec_one_host(
    ssh: &SshClient,
    target: &SshTarget,
    cmd: &str,
    timeout: Option<Duration>,
    privileged: bool,
    events: &crate::events::EventSender,
) -> bool {
    events.emit(PlutoEvent::HostPhase {
        host: target.name.clone(),
        phase: HostPhase::Running,
        detail: None,
    });

    let opts = SshExecOpts {
        mode: SshMode::Multiplexed,
        timeout,
        stream_logs: true,
        privileged,
    };

    match ssh.run(target, cmd, opts).await {
        Ok(out) if out.exit_code == 0 => {
            events.emit(PlutoEvent::HostPhase {
                host: target.name.clone(),
                phase: HostPhase::Done,
                detail: Some(format!("{}ms", out.elapsed_ms)),
            });
            true
        }
        Ok(out) => {
            events.emit(PlutoEvent::HostPhase {
                host: target.name.clone(),
                phase: HostPhase::Failed,
                detail: Some(format!("exit {}", out.exit_code)),
            });
            false
        }
        Err(err) => {
            events.emit(PlutoEvent::HostPhase {
                host: target.name.clone(),
                phase: HostPhase::Failed,
                detail: Some(err.to_string()),
            });
            false
        }
    }
}
