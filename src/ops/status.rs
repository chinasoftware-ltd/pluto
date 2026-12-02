use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::checks;
use crate::cli::StatusArgs;
use crate::config::NodeMeta;
use crate::error::{OpsError, PlutoError};
use crate::events::{DeployMode, EventSender, HostPhase, HostStatusReport, LockInfo, PlutoEvent};
use crate::ops::{OpsContext, resolve_git_rev};
use crate::selector::HostSelector;
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget};

/// Returns the single read-only shell command used to probe NixOS host status.
pub fn build_status_probe_cmd() -> &'static str {
    "echo \"CURRENT_SYSTEM=$(readlink -f /run/current-system 2>/dev/null || true)\"; \
     echo \"PROFILE_LINK=$(readlink /nix/var/nix/profiles/system 2>/dev/null || true)\"; \
     echo \"PROFILE_MTIME=$(stat -c %Y /nix/var/nix/profiles/system 2>/dev/null || true)\"; \
     REV=$(nixos-version --configuration-revision 2>/dev/null || /run/current-system/sw/bin/nixos-version --configuration-revision 2>/dev/null || true); \
     echo \"GIT_REV=$REV\"; \
     if [ -d /run/booted-system ]; then \
       echo 'BOOTED_EXISTS=1'; \
       echo \"BOOTED_KERNEL=$(readlink -f /run/booted-system/kernel 2>/dev/null || true)\"; \
       echo \"CURRENT_KERNEL=$(readlink -f /run/current-system/kernel 2>/dev/null || true)\"; \
       echo \"BOOTED_INITRD=$(readlink -f /run/booted-system/initrd 2>/dev/null || true)\"; \
       echo \"CURRENT_INITRD=$(readlink -f /run/current-system/initrd 2>/dev/null || true)\"; \
       echo \"BOOTED_MODULES=$(readlink -f /run/booted-system/kernel-modules 2>/dev/null || true)\"; \
       echo \"CURRENT_MODULES=$(readlink -f /run/current-system/kernel-modules 2>/dev/null || true)\"; \
       echo \"BOOTED_PARAMS=$(cat /run/booted-system/kernel-params 2>/dev/null || true)\"; \
       echo \"CURRENT_PARAMS=$(cat /run/current-system/kernel-params 2>/dev/null || true)\"; \
     else \
       echo 'BOOTED_EXISTS=0'; \
     fi; \
     echo 'FAILED_BEGIN'; \
     systemctl --failed --no-legend --plain --no-pager 2>/dev/null || true; \
     echo 'FAILED_END'; \
     echo 'LOCK_BEGIN'; \
     cat /run/pluto.lock 2>/dev/null || true; \
     echo ''; \
     echo 'LOCK_END'"
}

/// Parses the output of `build_status_probe_cmd` into a `HostStatusReport`.
pub fn parse_status_probe(stdout: &str, latency_ms: u64, now: DateTime<Utc>) -> HostStatusReport {
    let mut section = Section::None;
    let mut kv = ProbeValues::default();
    let mut failed_units = Vec::new();
    let mut lock_lines = Vec::new();

    for line in stdout.lines() {
        match line {
            "FAILED_BEGIN" => section = Section::Failed,
            "FAILED_END" | "LOCK_END" => section = Section::None,
            "LOCK_BEGIN" => section = Section::Lock,
            _ => match section {
                Section::Failed => {
                    if let Some(unit) = line.split_whitespace().next() {
                        failed_units.push(unit.to_string());
                    }
                }
                Section::Lock => lock_lines.push(line),
                Section::None => kv.apply_line(line),
            },
        }
    }

    let lock_raw = lock_lines.join("\n");
    let lock = if lock_raw.trim().is_empty() {
        None
    } else {
        serde_json::from_str::<LockInfo>(lock_raw.trim()).ok()
    };

    let generation = kv.profile_link.as_deref().and_then(parse_generation_number);
    let generation_age_secs = kv
        .profile_mtime
        .and_then(|mtime| now.timestamp().checked_sub(mtime))
        .map(|diff| diff.max(0) as u64);
    let reboot_required = kv.reboot_required();

    HostStatusReport {
        reachable: true,
        latency_ms: Some(latency_ms),
        generation,
        generation_age_secs,
        current_system: kv.current_system,
        git_rev: kv.git_rev,
        reboot_required,
        failed_units,
        lock,
        error: None,
    }
}

#[derive(Clone, Copy)]
enum Section {
    None,
    Failed,
    Lock,
}

#[derive(Default)]
struct ProbeValues {
    current_system: Option<String>,
    profile_link: Option<String>,
    profile_mtime: Option<i64>,
    git_rev: Option<String>,
    booted_exists: bool,
    booted_kernel: String,
    current_kernel: String,
    booted_initrd: String,
    current_initrd: String,
    booted_modules: String,
    current_modules: String,
    booted_params: String,
    current_params: String,
}

impl ProbeValues {
    fn apply_line(&mut self, line: &str) {
        let Some((key, val)) = line.split_once('=') else {
            return;
        };
        let val = val.trim();
        match key {
            "CURRENT_SYSTEM" => self.current_system = non_empty(val),
            "PROFILE_LINK" => self.profile_link = non_empty(val),
            "PROFILE_MTIME" => self.profile_mtime = val.parse().ok(),
            "GIT_REV" => self.git_rev = non_empty(val),
            "BOOTED_EXISTS" => self.booted_exists = val == "1",
            "BOOTED_KERNEL" => self.booted_kernel = val.to_string(),
            "CURRENT_KERNEL" => self.current_kernel = val.to_string(),
            "BOOTED_INITRD" => self.booted_initrd = val.to_string(),
            "CURRENT_INITRD" => self.current_initrd = val.to_string(),
            "BOOTED_MODULES" => self.booted_modules = val.to_string(),
            "CURRENT_MODULES" => self.current_modules = val.to_string(),
            "BOOTED_PARAMS" => self.booted_params = val.to_string(),
            "CURRENT_PARAMS" => self.current_params = val.to_string(),
            _ => {}
        }
    }

    fn reboot_required(&self) -> Option<bool> {
        if !self.booted_exists {
            return None;
        }
        Some(
            self.booted_kernel != self.current_kernel
                || self.booted_initrd != self.current_initrd
                || self.booted_modules != self.current_modules
                || self.booted_params != self.current_params,
        )
    }
}

fn non_empty(val: &str) -> Option<String> {
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn parse_generation_number(link: &str) -> Option<u64> {
    let base = link.rsplit('/').next().unwrap_or(link);
    let inner = base.strip_prefix("system-")?.strip_suffix("-link")?;
    inner.parse().ok()
}

struct ProbeJob {
    display_name: String,
    target: SshTarget,
    meta: NodeMeta,
}

/// Probes fleet status for one hive or all configured hives.
pub async fn run_status(
    ctx: &OpsContext<'_>,
    flake_ref: &str,
    args: &StatusArgs,
) -> Result<(), PlutoError> {
    let started = Instant::now();
    let selector = HostSelector::parse(&ctx.target.on, &ctx.target.wave)?;
    let (hive_label, git_rev, concurrency, jobs) =
        collect_status_jobs(ctx, flake_ref, args.all_hives, &selector).await?;

    ctx.events.emit(PlutoEvent::RunStarted {
        run_id: ctx.run_id.to_string(),
        hive: hive_label,
        git_rev,
        mode: DeployMode::Status,
    });

    for job in &jobs {
        ctx.events.emit(PlutoEvent::HostDiscovered {
            host: job.display_name.clone(),
            wave: job.meta.wave,
            arch: job.meta.system.clone(),
            build_on_target: job.meta.build_on_target,
        });
    }

    let ssh = Arc::new(SshClient::new(
        ctx.user_config.ssh.max_concurrent_auth,
        Some(ctx.events.clone()),
    )?);
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut tasks = JoinSet::new();
    let run_checks = args.checks;

    for job in jobs {
        let ssh = Arc::clone(&ssh);
        let sem = Arc::clone(&sem);
        let events = ctx.events.clone();
        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            probe_one_host(&ssh, job, run_checks, &events).await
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

async fn collect_status_jobs(
    ctx: &OpsContext<'_>,
    flake_ref: &str,
    all_hives: bool,
    selector: &HostSelector,
) -> Result<(String, String, usize, Vec<ProbeJob>), PlutoError> {
    if !all_hives {
        let hive_meta = ctx.evaluator.load_hive_meta(flake_ref).await?;
        let (_, node_meta) = ctx
            .evaluator
            .load_node_meta_for_selector(flake_ref, selector)
            .await?;
        let jobs = selector
            .filter(&node_meta)
            .into_iter()
            .map(|(name, meta)| ProbeJob {
                display_name: name.to_string(),
                target: SshTarget::from_node(name, meta),
                meta: meta.clone(),
            })
            .collect();
        return Ok((
            hive_meta.name,
            resolve_git_rev(flake_ref),
            hive_meta.rollout.concurrency,
            jobs,
        ));
    }

    if ctx.user_config.hives.is_empty() {
        return Err(OpsError::NoHivesConfigured.into());
    }

    let mut jobs = Vec::new();
    let mut max_concurrency = 1usize;
    for alias in ctx.user_config.hives.keys() {
        let href = ctx.user_config.resolve_hive(Some(alias))?;
        let hive_meta = ctx.evaluator.load_hive_meta(&href.flake_ref).await?;
        let (_, node_meta) = ctx
            .evaluator
            .load_node_meta_for_selector(&href.flake_ref, selector)
            .await?;
        max_concurrency = max_concurrency.max(hive_meta.rollout.concurrency);
        for (name, meta) in selector.filter(&node_meta) {
            let display_name = format!("{alias}/{name}");
            let mut target = SshTarget::from_node(name, meta);
            target.name = display_name.clone();
            jobs.push(ProbeJob {
                display_name,
                target,
                meta: meta.clone(),
            });
        }
    }

    Ok(("all-hives".to_string(), "multi".to_string(), max_concurrency, jobs))
}

async fn probe_one_host(
    ssh: &SshClient,
    job: ProbeJob,
    run_checks: bool,
    events: &EventSender,
) -> bool {
    events.emit(PlutoEvent::HostPhase {
        host: job.display_name.clone(),
        phase: HostPhase::Running,
        detail: Some("probing status".to_string()),
    });

    let opts = SshExecOpts {
        mode: SshMode::Multiplexed,
        timeout: Some(Duration::from_secs(20)),
        stream_logs: false,
        privileged: false,
    };

    match ssh.run(&job.target, build_status_probe_cmd(), opts).await {
        Ok(out) if out.exit_code == 0 => {
            let report = parse_status_probe(&out.stdout, out.elapsed_ms, Utc::now());
            if let Some(lock) = &report.lock {
                events.emit(PlutoEvent::HostLocked {
                    host: job.display_name.clone(),
                    holder: lock.clone(),
                });
            }
            events.emit(PlutoEvent::HostStatus {
                host: job.display_name.clone(),
                status: Box::new(report),
            });

            if !run_checks || job.meta.checks.is_empty() {
                events.emit(PlutoEvent::HostPhase {
                    host: job.display_name,
                    phase: HostPhase::Done,
                    detail: None,
                });
                return true;
            }

            events.emit(PlutoEvent::HostPhase {
                host: job.display_name.clone(),
                phase: HostPhase::Checking,
                detail: Some(format!("{} check(s)", job.meta.checks.len())),
            });
            let outcomes =
                checks::run_custom_checks(ssh, &job.target, &job.meta.checks, events).await;
            let failed_count = outcomes.iter().filter(|c| !c.passed).count();
            if failed_count > 0 {
                events.emit(PlutoEvent::HostPhase {
                    host: job.display_name,
                    phase: HostPhase::Failed,
                    detail: Some(format!("{failed_count}/{} checks failed", outcomes.len())),
                });
                false
            } else {
                events.emit(PlutoEvent::HostPhase {
                    host: job.display_name,
                    phase: HostPhase::Done,
                    detail: None,
                });
                true
            }
        }
        Ok(out) => {
            let msg = if out.stderr.trim().is_empty() {
                format!("probe exited with {}", out.exit_code)
            } else {
                out.stderr.trim().to_string()
            };
            emit_unreachable(&job.display_name, msg, events);
            false
        }
        Err(err) => {
            emit_unreachable(&job.display_name, err.to_string(), events);
            false
        }
    }
}

fn emit_unreachable(host: &str, message: String, events: &EventSender) {
    events.emit(PlutoEvent::HostStatus {
        host: host.to_string(),
        status: Box::new(HostStatusReport {
            reachable: false,
            error: Some(message.clone()),
            ..HostStatusReport::default()
        }),
    });
    events.emit(PlutoEvent::HostPhase {
        host: host.to_string(),
        phase: HostPhase::Failed,
        detail: Some(message),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn base_probe<'a>(
        kernel: &'a str,
        initrd: &'a str,
        modules: &'a str,
        params: &'a str,
    ) -> String {
        format!(
            concat!(
                "CURRENT_SYSTEM=/nix/store/new-system\n",
                "PROFILE_LINK=system-42-link\n",
                "PROFILE_MTIME=1796144400\n",
                "GIT_REV=a1b2c3d.dirty\n",
                "BOOTED_EXISTS=1\n",
                "BOOTED_KERNEL=/nix/store/k-old\n",
                "CURRENT_KERNEL={kernel}\n",
                "BOOTED_INITRD=/nix/store/i-old\n",
                "CURRENT_INITRD={initrd}\n",
                "BOOTED_MODULES=/nix/store/m-old\n",
                "CURRENT_MODULES={modules}\n",
                "BOOTED_PARAMS=loglevel=4\n",
                "CURRENT_PARAMS={params}\n",
                "FAILED_BEGIN\n",
                "FAILED_END\n",
                "LOCK_BEGIN\n",
                "LOCK_END\n",
            ),
            kernel = kernel,
            initrd = initrd,
            modules = modules,
            params = params,
        )
    }

    #[test]
    fn parses_healthy_host_status() {
        let now = Utc.timestamp_opt(1_796_148_000, 0).unwrap();
        let stdout = base_probe(
            "/nix/store/k-old",
            "/nix/store/i-old",
            "/nix/store/m-old",
            "loglevel=4",
        );
        let report = parse_status_probe(&stdout, 18, now);
        assert!(report.reachable);
        assert_eq!(report.latency_ms, Some(18));
        assert_eq!(report.generation, Some(42));
        assert_eq!(report.generation_age_secs, Some(3600));
        assert_eq!(report.git_rev.as_deref(), Some("a1b2c3d.dirty"));
        assert_eq!(report.reboot_required, Some(false));
        assert!(report.failed_units.is_empty());
        assert!(report.lock.is_none());
    }

    #[test]
    fn detects_all_four_reboot_triggers() {
        let now = Utc.timestamp_opt(1_796_148_000, 0).unwrap();

        let k = base_probe(
            "/nix/store/k-new",
            "/nix/store/i-old",
            "/nix/store/m-old",
            "loglevel=4",
        );
        assert_eq!(parse_status_probe(&k, 10, now).reboot_required, Some(true));

        let i = base_probe(
            "/nix/store/k-old",
            "/nix/store/i-new",
            "/nix/store/m-old",
            "loglevel=4",
        );
        assert_eq!(parse_status_probe(&i, 10, now).reboot_required, Some(true));

        let m = base_probe(
            "/nix/store/k-old",
            "/nix/store/i-old",
            "/nix/store/m-new",
            "loglevel=4",
        );
        assert_eq!(parse_status_probe(&m, 10, now).reboot_required, Some(true));

        let p = base_probe(
            "/nix/store/k-old",
            "/nix/store/i-old",
            "/nix/store/m-old",
            "loglevel=4 quiet",
        );
        assert_eq!(parse_status_probe(&p, 10, now).reboot_required, Some(true));
    }

    #[test]
    fn parses_failed_units_lock_and_missing_booted_system() {
        let now = Utc.timestamp_opt(1_796_148_000, 0).unwrap();
        let stdout = concat!(
            "CURRENT_SYSTEM=/nix/store/sys\n",
            "PROFILE_LINK=/nix/var/nix/profiles/system-7-link\n",
            "PROFILE_MTIME=\n",
            "GIT_REV=\n",
            "BOOTED_EXISTS=0\n",
            "FAILED_BEGIN\n",
            "my-api.service loaded failed failed My API\n",
            "nginx.service loaded failed failed Nginx\n",
            "FAILED_END\n",
            "LOCK_BEGIN\n",
            r#"{"engineer":"alice","git_rev":"deadbeef","run_id":"run-9","started_at":"2026-12-01T18:00:00Z"}"#,
            "\nLOCK_END\n",
        );
        let report = parse_status_probe(stdout, 5, now);
        assert_eq!(report.generation, Some(7));
        assert_eq!(report.generation_age_secs, None);
        assert_eq!(report.git_rev, None);
        assert_eq!(report.reboot_required, None);
        assert_eq!(report.failed_units, vec!["my-api.service", "nginx.service"]);
        assert_eq!(report.lock.unwrap().run_id, "run-9");
    }
}
