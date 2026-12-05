use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use snafu::ResultExt;

use crate::cli::{ReplayArgs, ReplaySpeed};
use crate::error::{EventError, ParseRunLogSnafu, PlutoError, ReadRunLogSnafu};
use crate::events::{EventEnvelope, default_runs_dir};
use crate::ops::OpsContext;

/// Resolves a `pluto replay` target (`latest`, path, run ID, or prefix) to a JSONL file.
pub fn resolve_run_log_path(runs_dir: &Path, spec: &str) -> Result<PathBuf, EventError> {
    if spec == "latest" {
        return list_jsonl_files(runs_dir)
            .into_iter()
            .next()
            .ok_or_else(|| EventError::RunLogNotFound {
                spec: spec.to_string(),
            });
    }

    let as_path = Path::new(spec);
    if as_path.is_file() {
        return Ok(as_path.to_path_buf());
    }

    let direct = runs_dir.join(spec);
    if direct.is_file() {
        return Ok(direct);
    }

    let with_ext = runs_dir.join(format!("{spec}.jsonl"));
    if with_ext.is_file() {
        return Ok(with_ext);
    }

    list_jsonl_files(runs_dir)
        .into_iter()
        .find(|p| {
            p.file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|stem| stem.starts_with(spec))
        })
        .ok_or_else(|| EventError::RunLogNotFound {
            spec: spec.to_string(),
        })
}

fn list_jsonl_files(runs_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(runs_dir) else {
        return Vec::new();
    };

    let mut files: Vec<(SystemTime, String, PathBuf)> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("jsonl"))
        .map(|p| {
            let mtime = p
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            (mtime, name, p)
        })
        .collect();

    files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    files.into_iter().map(|(_, _, p)| p).collect()
}

/// Loads and parses every `EventEnvelope` line from a saved JSONL run log.
pub fn load_run_log(path: &Path) -> Result<Vec<EventEnvelope>, EventError> {
    let raw = std::fs::read_to_string(path).context(ReadRunLogSnafu {
        path: path.to_path_buf(),
    })?;
    let mut events = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let env = serde_json::from_str::<EventEnvelope>(trimmed).context(ParseRunLogSnafu {
            path: path.to_path_buf(),
            line: idx + 1,
        })?;
        events.push(env);
    }
    Ok(events)
}

/// Streams a saved run log into `ctx.events` either instantly or paced by event timestamps.
pub async fn run_replay(ctx: &OpsContext<'_>, args: &ReplayArgs) -> Result<(), PlutoError> {
    let path = resolve_run_log_path(&default_runs_dir(), &args.run)?;
    run_replay_from_path(ctx, &path, args.speed).await
}

/// Streams events from an explicit run log `path` at `speed`, stopping cleanly on `ctx.shutdown`.
pub async fn run_replay_from_path(
    ctx: &OpsContext<'_>,
    path: &Path,
    speed: ReplaySpeed,
) -> Result<(), PlutoError> {
    let envelopes = load_run_log(path)?;
    let mut prev_ts: Option<chrono::DateTime<chrono::Utc>> = None;

    for (idx, env) in envelopes.into_iter().enumerate() {
        if speed == ReplaySpeed::Realtime
            && let Some(prev) = prev_ts
            && let Ok(delta) = (env.ts - prev).to_std()
        {
            let capped = delta.min(Duration::from_secs(2));
            if !capped.is_zero() {
                tokio::select! {
                    _ = tokio::time::sleep(capped) => {}
                    _ = ctx.shutdown.notified() => return Ok(()),
                }
            }
        }
        prev_ts = Some(env.ts);
        ctx.events.emit(env.event);
        if speed == ReplaySpeed::Instant && idx % 64 == 63 {
            tokio::task::yield_now().await;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use chrono::Utc;
    use tokio::sync::Notify;
    use crate::cli::TargetArgs;
    use crate::config::UserConfig;
    use crate::eval::NixEvaluator;
    use crate::events::{DeployMode, EventBus, HostPhase, PlutoEvent, RunRecorder};
    use tempfile::TempDir;

    fn write_sample_log(dir: &Path, id: &str, secs_offset: i64) -> PathBuf {
        let mut rec = RunRecorder::create_in(dir, id).unwrap();
        let t0 = Utc::now() + chrono::Duration::seconds(secs_offset);
        rec.record(&EventEnvelope {
            ts: t0,
            event: PlutoEvent::RunStarted {
                run_id: id.to_string(),
                hive: "lab".to_string(),
                git_rev: "deadbeef".to_string(),
                mode: DeployMode::Apply,
            },
        })
        .unwrap();
        rec.record(&EventEnvelope {
            ts: t0 + chrono::Duration::seconds(5),
            event: PlutoEvent::HostPhase {
                host: "vm-01".to_string(),
                phase: HostPhase::Done,
                detail: None,
            },
        })
        .unwrap();
        rec.record(&EventEnvelope {
            ts: t0 + chrono::Duration::seconds(6),
            event: PlutoEvent::RunFinished {
                exit_code: 0,
                duration_ms: 6000,
            },
        })
        .unwrap();
        rec.path().to_path_buf()
    }

    #[test]
    fn resolves_latest_id_path_prefix_and_reports_missing() {
        let dir = TempDir::new().unwrap();
        let _old = write_sample_log(dir.path(), "20261201T100000Z-1-0", 0);
        std::thread::sleep(Duration::from_millis(15));
        let newest = write_sample_log(dir.path(), "20261201T120000Z-2-0", 0);

        assert_eq!(resolve_run_log_path(dir.path(), "latest").unwrap(), newest);
        assert_eq!(
            resolve_run_log_path(dir.path(), "20261201T100000Z-1-0").unwrap(),
            dir.path().join("20261201T100000Z-1-0.jsonl")
        );
        assert_eq!(
            resolve_run_log_path(dir.path(), newest.to_str().unwrap()).unwrap(),
            newest
        );
        assert_eq!(
            resolve_run_log_path(dir.path(), "20261201T12").unwrap(),
            newest
        );
        assert!(matches!(
            resolve_run_log_path(dir.path(), "does-not-exist"),
            Err(EventError::RunLogNotFound { .. })
        ));
    }

    #[test]
    fn loads_valid_jsonl_and_reports_parse_line_number() {
        let dir = TempDir::new().unwrap();
        let path = write_sample_log(dir.path(), "run-a", 0);
        let events = load_run_log(&path).unwrap();
        assert_eq!(events.len(), 3);

        let bad_path = dir.path().join("bad.jsonl");
        std::fs::write(
            &bad_path,
            format!("{}\nnot-json\n", serde_json::to_string(&events[0]).unwrap()),
        )
        .unwrap();
        assert!(matches!(
            load_run_log(&bad_path),
            Err(EventError::ParseRunLog { line: 2, .. })
        ));
    }

    #[tokio::test]
    async fn replays_instant_and_cancels_realtime_on_shutdown() {
        let dir = TempDir::new().unwrap();
        let path = write_sample_log(dir.path(), "run-replay", 0);

        let (tx, mut rx) = EventBus::channel();
        let target = TargetArgs::default();
        let user_config = UserConfig::default();
        let evaluator = NixEvaluator::new();
        let shutdown = Arc::new(Notify::new());
        let ctx = OpsContext {
            target: &target,
            user_config: &user_config,
            evaluator: &evaluator,
            events: tx,
            run_id: "replay",
            control_rx: Mutex::new(None),
            shutdown: Arc::clone(&shutdown),
            ui_pause: None,
        };

        run_replay_from_path(&ctx, &path, ReplaySpeed::Instant)
            .await
            .unwrap();
        drop(ctx);

        let mut received = Vec::new();
        while let Some(ev) = rx.recv().await {
            received.push(ev.event);
        }
        assert_eq!(received.len(), 3);
        assert!(matches!(received[2], PlutoEvent::RunFinished { exit_code: 0, .. }));

        let (tx2, _rx2) = EventBus::channel();
        let shutdown2 = Arc::new(Notify::new());
        let shut_trigger = Arc::clone(&shutdown2);
        let ctx2 = OpsContext {
            target: &target,
            user_config: &user_config,
            evaluator: &evaluator,
            events: tx2,
            run_id: "replay-2",
            control_rx: Mutex::new(None),
            shutdown: shutdown2,
            ui_pause: None,
        };

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            shut_trigger.notify_waiters();
        });

        let started = std::time::Instant::now();
        run_replay_from_path(&ctx2, &path, ReplaySpeed::Realtime)
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
