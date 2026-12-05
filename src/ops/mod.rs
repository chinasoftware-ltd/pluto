/// Full evaluation, build, transfer, and activation rollout.
pub mod apply;
/// Fleet security posture, drift, and CVE auditing.
pub mod audit;
/// Evaluation and closure building without target activation.
pub mod build;
/// Strictly read-only change diffing and closure inspection.
pub mod diff;
/// Host system and per-host NixOS option evaluation.
pub mod eval;
/// Ad-hoc parallel command execution across hosts.
pub mod exec;
/// Remote host lock inspection and clearing.
pub mod locks;
/// Replays saved JSONL run logs through the frontend consumer.
pub mod replay;
/// Host generation rollback with health verification.
pub mod rollback;
/// Read-only fleet status probing.
pub mod status;

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::process::Command as AsyncCommand;
use tokio::sync::{Notify, mpsc};
use tracing::debug;

use crate::cli::TargetArgs;
use crate::config::UserConfig;
use crate::eval::NixEvaluator;
use crate::events::{ControlMsg, EventSender};
use crate::ui::{UiPauseGuard, UiPauseHandle};

/// Shared context passed into fleet operation runners.
pub struct OpsContext<'a> {
    pub target: &'a TargetArgs,
    pub user_config: &'a UserConfig,
    pub evaluator: &'a NixEvaluator,
    pub events: EventSender,
    pub run_id: &'a str,
    pub control_rx: Mutex<Option<mpsc::Receiver<ControlMsg>>>,
    pub shutdown: Arc<Notify>,
    pub ui_pause: Option<UiPauseHandle>,
}

impl OpsContext<'_> {
    /// Takes the optional operator control channel receiver once for the wave runner.
    pub fn take_control_rx(&self) -> Option<mpsc::Receiver<ControlMsg>> {
        self.control_rx.lock().ok().and_then(|mut g| g.take())
    }

    /// Pauses inline or plain UI consumer output while an interactive TTY prompt runs.
    pub async fn pause_ui(&self) -> Option<UiPauseGuard> {
        match &self.ui_pause {
            Some(handle) => Some(handle.pause().await),
            None => None,
        }
    }
}

/// Summary of missing upstream commits when a local git branch is behind its tracking branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitUpstreamStatus {
    pub branch: String,
    pub upstream: String,
    pub behind: usize,
    pub ahead: usize,
    pub missing_commits: Vec<String>,
}

/// Resolves a short git revision (with `-dirty` suffix if modified) for a local flake path.
pub fn resolve_git_rev(flake_ref: &str) -> String {
    let raw = flake_ref.strip_prefix("path:").unwrap_or(flake_ref);
    let path = Path::new(raw);
    if !path.exists() {
        return "unknown".to_string();
    }

    let head = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(["rev-parse", "--short", "HEAD"])
        .output();
    let Ok(head_out) = head else {
        return "unknown".to_string();
    };
    if !head_out.status.success() {
        return "dirty".to_string();
    }

    let mut rev = String::from_utf8_lossy(&head_out.stdout).trim().to_string();
    if let Ok(dirty_out) = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(["status", "--porcelain"])
        .output()
        && dirty_out.status.success()
        && !dirty_out.stdout.is_empty()
    {
        rev.push_str("-dirty");
    }
    rev
}

/// Checks whether a local flake's git branch is missing commits from its upstream tracking branch.
pub async fn check_git_upstream(flake_ref: &str) -> Option<GitUpstreamStatus> {
    let raw = flake_ref.strip_prefix("path:").unwrap_or(flake_ref);
    let path = Path::new(raw);
    if !path.exists() {
        return None;
    }

    let branch = run_git_stdout(path, &["symbolic-ref", "--short", "HEAD"]).await?;
    let upstream =
        run_git_stdout(path, &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"])
            .await?;

    refresh_upstream_ref(path, &branch).await;

    let counts = run_git_stdout(path, &["rev-list", "--left-right", "--count", "HEAD...@{u}"])
        .await?;
    let (ahead, behind) = parse_ahead_behind(&counts)?;
    if behind == 0 {
        return None;
    }

    let log_out = run_git_stdout(
        path,
        &["log", "--format=%h %s", "-n", "5", "HEAD..@{u}"],
    )
    .await
    .unwrap_or_default();
    let missing_commits = log_out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    Some(GitUpstreamStatus {
        branch,
        upstream,
        behind,
        ahead,
        missing_commits,
    })
}

async fn refresh_upstream_ref(path: &Path, branch: &str) {
    let remote_key = format!("branch.{branch}.remote");
    let merge_key = format!("branch.{branch}.merge");
    let remote = run_git_stdout(path, &["config", "--get", &remote_key]).await;
    let merge = run_git_stdout(path, &["config", "--get", &merge_key]).await;

    let mut cmd = AsyncCommand::new("git");
    cmd.arg("-C")
        .arg(path)
        .args(["fetch", "--no-tags", "--quiet"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    if let (Some(rem), Some(m)) = (remote, merge) {
        let remote_branch = m.strip_prefix("refs/heads/").unwrap_or(&m);
        cmd.arg(rem).arg(remote_branch);
    }

    match tokio::time::timeout(Duration::from_secs(8), cmd.status()).await {
        Ok(Ok(status)) if status.success() => {}
        Ok(Ok(status)) => debug!("git fetch exited with {status}, falling back to local tracking ref"),
        Ok(Err(err)) => debug!("git fetch failed ({err}), falling back to local tracking ref"),
        Err(_) => debug!("git fetch timed out, falling back to local tracking ref"),
    }
}

async fn run_git_stdout(path: &Path, args: &[&str]) -> Option<String> {
    let output = AsyncCommand::new("git")
        .arg("-C")
        .arg(path)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn parse_ahead_behind(raw: &str) -> Option<(usize, usize)> {
    let mut parts = raw.split_whitespace();
    let ahead = parts.next()?.parse().ok()?;
    let behind = parts.next()?.parse().ok()?;
    Some((ahead, behind))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn git_ok(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[tokio::test]
    async fn detects_missing_upstream_commits_after_remote_push() {
        let tmp = TempDir::new().unwrap();
        let remote = tmp.path().join("remote.git");
        let peer = tmp.path().join("peer");
        let local = tmp.path().join("local");
        std::fs::create_dir_all(&remote).unwrap();

        git_ok(&remote, &["init", "--bare", "-b", "main"]);
        git_ok(
            tmp.path(),
            &["clone", remote.to_str().unwrap(), peer.to_str().unwrap()],
        );
        std::fs::write(peer.join("flake.nix"), "{}\n").unwrap();
        git_ok(&peer, &["add", "flake.nix"]);
        git_ok(&peer, &["commit", "-m", "chore: initial commit"]);
        git_ok(&peer, &["push", "-u", "origin", "main"]);

        git_ok(
            tmp.path(),
            &["clone", remote.to_str().unwrap(), local.to_str().unwrap()],
        );
        assert!(check_git_upstream(local.to_str().unwrap()).await.is_none());

        std::fs::write(peer.join("flake.nix"), "{ a = 1; }\n").unwrap();
        git_ok(&peer, &["commit", "-am", "fix: tighten firewall"]);
        std::fs::write(peer.join("flake.nix"), "{ a = 2; }\n").unwrap();
        git_ok(&peer, &["commit", "-am", "feat: add exporter"]);
        git_ok(&peer, &["push", "origin", "main"]);

        let status = check_git_upstream(local.to_str().unwrap()).await.unwrap();
        assert_eq!(status.branch, "main");
        assert_eq!(status.upstream, "origin/main");
        assert_eq!(status.behind, 2);
        assert_eq!(status.ahead, 0);
        assert_eq!(status.missing_commits.len(), 2);
        assert!(status.missing_commits[0].contains("feat: add exporter"));
        assert!(status.missing_commits[1].contains("fix: tighten firewall"));
    }
}
