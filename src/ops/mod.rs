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
use std::process::Command;
use std::sync::{Arc, Mutex};

use tokio::sync::{Notify, mpsc};

use crate::cli::TargetArgs;
use crate::config::UserConfig;
use crate::eval::NixEvaluator;
use crate::events::{ControlMsg, EventSender};

/// Shared context passed into fleet operation runners.
pub struct OpsContext<'a> {
    pub target: &'a TargetArgs,
    pub user_config: &'a UserConfig,
    pub evaluator: &'a NixEvaluator,
    pub events: EventSender,
    pub run_id: &'a str,
    pub control_rx: Mutex<Option<mpsc::Receiver<ControlMsg>>>,
    pub shutdown: Arc<Notify>,
}

impl OpsContext<'_> {
    /// Takes the optional operator control channel receiver once for the wave runner.
    pub fn take_control_rx(&self) -> Option<mpsc::Receiver<ControlMsg>> {
        self.control_rx.lock().ok().and_then(|mut g| g.take())
    }
}

/// Resolves a short git revision (with `-dirty` suffix if modified) for a local flake path.
pub fn resolve_git_rev(flake_ref: &str) -> String {
    let path = Path::new(flake_ref);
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
