/// Full evaluation, build, transfer, and activation rollout.
pub mod apply;
/// Ad-hoc parallel command execution across hosts.
pub mod exec;
/// Remote host lock inspection and clearing.
pub mod locks;
/// Strictly read-only change planning and closure diffing.
pub mod plan;
/// Host generation rollback with health verification.
pub mod rollback;
/// Read-only fleet status probing.
pub mod status;

use std::path::Path;
use std::process::Command;

use crate::cli::TargetArgs;
use crate::config::UserConfig;
use crate::eval::NixEvaluator;
use crate::events::EventSender;

/// Shared context passed into fleet operation runners.
pub struct OpsContext<'a> {
    pub target: &'a TargetArgs,
    pub user_config: &'a UserConfig,
    pub evaluator: &'a NixEvaluator,
    pub events: EventSender,
    pub run_id: &'a str,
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
