use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::cli::{LocksAction, LocksArgs};
use crate::error::{OpsError, PlutoError};
use crate::events::{DeployMode, EventSender, HostPhase, LockInfo, LogStream, PlutoEvent};
use crate::ops::{OpsContext, resolve_git_rev};
use crate::selector::HostSelector;
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget};

/// Path of the exclusive per-host deployment lock file on target hosts.
pub const REMOTE_LOCK_PATH: &str = "/run/pluto.lock";

/// Parsed state of `/run/pluto.lock` on a target host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockProbe {
    pub path_exists: bool,
    pub active_flock: bool,
    pub info: Option<LockInfo>,
    pub raw: Option<String>,
}

/// Parses a human duration string like `30s`, `15m`, `2h`, or `1d`.
pub fn parse_duration(raw: &str) -> Result<Duration, OpsError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 {
        return Err(OpsError::InvalidDuration {
            raw: raw.to_string(),
        });
    }
    let (num_part, unit) = trimmed.split_at(trimmed.len() - 1);
    let value: u64 = num_part.parse().map_err(|_| OpsError::InvalidDuration {
        raw: raw.to_string(),
    })?;
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => {
            return Err(OpsError::InvalidDuration {
                raw: raw.to_string(),
            });
        }
    };
    Ok(Duration::from_secs(value.saturating_mul(multiplier)))
}

/// Returns the read-only shell command used to inspect `/run/pluto.lock`.
pub fn build_lock_probe_cmd() -> &'static str {
    "if [ -e /run/pluto.lock ]; then \
       echo 'EXISTS=1'; \
       if command -v flock >/dev/null 2>&1; then \
         if flock -n /run/pluto.lock true 2>/dev/null; then echo 'LOCKED=0'; else echo 'LOCKED=1'; fi; \
       else \
         echo 'LOCKED=0'; \
       fi; \
       echo 'PAYLOAD_BEGIN'; \
       cat /run/pluto.lock 2>/dev/null || true; \
       echo ''; \
       echo 'PAYLOAD_END'; \
     else \
       echo 'EXISTS=0'; \
       echo 'LOCKED=0'; \
     fi"
}

/// Parses the structured stdout emitted by `build_lock_probe_cmd`.
pub fn parse_lock_probe(stdout: &str) -> LockProbe {
    let mut path_exists = false;
    let mut active_flock = false;
    let mut in_payload = false;
    let mut payload_lines = Vec::new();

    for line in stdout.lines() {
        if line == "PAYLOAD_BEGIN" {
            in_payload = true;
            continue;
        }
        if line == "PAYLOAD_END" {
            in_payload = false;
            continue;
        }
        if in_payload {
            payload_lines.push(line);
            continue;
        }
        if line == "EXISTS=1" {
            path_exists = true;
        } else if line == "LOCKED=1" {
            active_flock = true;
        }
    }

    let raw_joined = payload_lines.join("\n");
    let raw_trimmed = raw_joined.trim();
    let (info, raw) = if raw_trimmed.is_empty() {
        (None, None)
    } else {
        let parsed = serde_json::from_str::<LockInfo>(raw_trimmed).ok();
        (parsed, Some(raw_trimmed.to_string()))
    };

    LockProbe {
        path_exists,
        active_flock,
        info,
        raw,
    }
}

/// Runs `pluto locks list` or `pluto locks unlock` across selected hosts.
pub async fn run_locks(
    ctx: &OpsContext<'_>,
    flake_ref: &str,
    args: &LocksArgs,
) -> Result<(), PlutoError> {
    let action = args.action.clone().unwrap_or(LocksAction::List);
    if matches!(action, LocksAction::Unlock { force: false }) {
        return Err(OpsError::UnlockRequiresForce.into());
    }
    let stale_after = args
        .stale_after
        .as_deref()
        .map(parse_duration)
        .transpose()?;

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
        mode: DeployMode::Locks,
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
    let sem = Arc::new(Semaphore::new(hive_meta.rollout.concurrency.max(1)));
    let mut tasks = JoinSet::new();

    for &(name, meta) in &selected {
        let ssh = Arc::clone(&ssh);
        let sem = Arc::clone(&sem);
        let events = ctx.events.clone();
        let target = SshTarget::from_node(name, meta);
        let action_clone = action.clone();

        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            handle_host_lock(&ssh, &target, &action_clone, stale_after, &events).await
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

async fn handle_host_lock(
    ssh: &SshClient,
    target: &SshTarget,
    action: &LocksAction,
    stale_after: Option<Duration>,
    events: &EventSender,
) -> bool {
    events.emit(PlutoEvent::HostPhase {
        host: target.name.clone(),
        phase: HostPhase::Running,
        detail: Some("probing lock".to_string()),
    });

    let opts = SshExecOpts {
        mode: SshMode::Multiplexed,
        timeout: Some(Duration::from_secs(20)),
        stream_logs: false,
        privileged: false,
    };

    let output = match ssh.run(target, build_lock_probe_cmd(), opts).await {
        Ok(out) => out,
        Err(err) => {
            events.emit(PlutoEvent::HostPhase {
                host: target.name.clone(),
                phase: HostPhase::Failed,
                detail: Some(err.to_string()),
            });
            return false;
        }
    };

    if output.exit_code != 0 {
        events.emit(PlutoEvent::HostPhase {
            host: target.name.clone(),
            phase: HostPhase::Failed,
            detail: Some(output.stderr.trim().to_string()),
        });
        return false;
    }

    let probe = parse_lock_probe(&output.stdout);
    match action {
        LocksAction::List => finish_list(&target.name, probe, events),
        LocksAction::Unlock { .. } => finish_unlock(ssh, target, probe, stale_after, events).await,
    }
}

fn finish_list(host: &str, probe: LockProbe, events: &EventSender) -> bool {
    if let Some(info) = probe.info {
        events.emit(PlutoEvent::HostLocked {
            host: host.to_string(),
            holder: info,
        });
    } else if probe.path_exists {
        let msg = match probe.raw {
            Some(raw) => format!("lock exists (unparsed): {raw}"),
            None => "lock file exists (empty)".to_string(),
        };
        events.emit_log(host, LogStream::Stdout, msg);
    }

    events.emit(PlutoEvent::HostPhase {
        host: host.to_string(),
        phase: HostPhase::Done,
        detail: Some(if probe.active_flock {
            "active".to_string()
        } else if probe.path_exists {
            "stale".to_string()
        } else {
            "unlocked".to_string()
        }),
    });
    true
}

async fn finish_unlock(
    ssh: &SshClient,
    target: &SshTarget,
    probe: LockProbe,
    stale_after: Option<Duration>,
    events: &EventSender,
) -> bool {
    if !probe.path_exists {
        events.emit(PlutoEvent::HostPhase {
            host: target.name.clone(),
            phase: HostPhase::Skipped,
            detail: Some("unlocked".to_string()),
        });
        return true;
    }

    if let (Some(min_age), Some(info)) = (stale_after, &probe.info) {
        let age = Utc::now()
            .signed_duration_since(info.started_at)
            .to_std()
            .unwrap_or_default();
        if age < min_age {
            events.emit(PlutoEvent::HostLocked {
                host: target.name.clone(),
                holder: info.clone(),
            });
            events.emit(PlutoEvent::HostPhase {
                host: target.name.clone(),
                phase: HostPhase::Skipped,
                detail: Some("lock newer than stale threshold".to_string()),
            });
            return true;
        }
    }

    let rm_opts = SshExecOpts {
        mode: SshMode::Multiplexed,
        timeout: Some(Duration::from_secs(20)),
        stream_logs: false,
        privileged: true,
    };

    match ssh
        .run_privileged(target, "rm -f /run/pluto.lock", rm_opts)
        .await
    {
        Ok(out) if out.exit_code == 0 => {
            events.emit_log(&target.name, LogStream::Stdout, "removed /run/pluto.lock");
            events.emit(PlutoEvent::HostPhase {
                host: target.name.clone(),
                phase: HostPhase::Done,
                detail: Some("unlocked".to_string()),
            });
            true
        }
        Ok(out) => {
            events.emit(PlutoEvent::HostPhase {
                host: target.name.clone(),
                phase: HostPhase::Failed,
                detail: Some(out.stderr.trim().to_string()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_duration_units() {
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86_400));
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("5w").is_err());
        assert!(parse_duration("").is_err());
    }

    #[test]
    fn parses_unlocked_and_locked_probe_outputs() {
        let unlocked = parse_lock_probe("EXISTS=0\nLOCKED=0\n");
        assert!(!unlocked.path_exists);
        assert!(!unlocked.active_flock);
        assert!(unlocked.info.is_none());

        let locked_stdout = concat!(
            "EXISTS=1\n",
            "LOCKED=1\n",
            "PAYLOAD_BEGIN\n",
            r#"{"engineer":"alice","git_rev":"a1b2c3d","run_id":"run-1","started_at":"2026-12-01T18:00:00Z"}"#,
            "\nPAYLOAD_END\n"
        );
        let locked = parse_lock_probe(locked_stdout);
        assert!(locked.path_exists);
        assert!(locked.active_flock);
        let info = locked.info.unwrap();
        assert_eq!(info.engineer, "alice");
        assert_eq!(info.run_id, "run-1");
    }
}
