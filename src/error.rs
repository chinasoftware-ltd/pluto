use std::path::PathBuf;

use snafu::Snafu;

/// Top-level error returned by Pluto commands.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum PlutoError {
    #[snafu(display("{source}"))]
    Config { source: ConfigError },

    #[snafu(display("{source}"))]
    Selector { source: SelectorError },

    #[snafu(display("{source}"))]
    Eval { source: EvalError },

    #[snafu(display("{source}"))]
    Ssh { source: SshError },

    #[snafu(display("{source}"))]
    Event { source: EventError },

    #[snafu(display("{source}"))]
    Ops { source: OpsError },

    #[snafu(display("{source}"))]
    Build { source: BuildError },

    #[snafu(display("{source}"))]
    Activate { source: ActivateError },

    #[snafu(display("{source}"))]
    Audit { source: AuditError },

    #[snafu(display("{count} host(s) failed"))]
    HostFailures { count: usize },

    #[snafu(display("{count} host(s) failed evaluation"))]
    EvalFailures { count: usize },

    #[snafu(display("{count} host(s) have pending changes"))]
    DriftDetected { count: usize },

    #[snafu(display("{count} audit finding(s) exceeded threshold"))]
    AuditFindings { count: usize },

    #[snafu(display(
        "wave {wave} stopped: {failed} failed, {rolled_back} rolled back (max failures: {max_failures})"
    ))]
    WaveStopped {
        wave: i32,
        failed: usize,
        rolled_back: usize,
        max_failures: usize,
    },

    #[snafu(display("deployment aborted by operator"))]
    Aborted,

    #[snafu(display("interrupted"))]
    Interrupted,

    #[snafu(display("command '{command}' is not implemented yet"))]
    UnimplementedCommand { command: &'static str },
}

impl PlutoError {
    /// Returns the process exit code corresponding to this error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Config { .. }
            | Self::Selector { .. }
            | Self::Eval { .. }
            | Self::EvalFailures { .. }
            | Self::DriftDetected { .. }
            | Self::AuditFindings { .. }
            | Self::UnimplementedCommand { .. } => 2,
            Self::Ops { source } => source.exit_code(),
            Self::Build { source } => source.exit_code(),
            Self::Activate { source } => source.exit_code(),
            Self::Audit { source } => source.exit_code(),
            Self::Event { source } => source.exit_code(),
            Self::Ssh { .. }
            | Self::HostFailures { .. }
            | Self::WaveStopped { .. }
            | Self::Aborted => 1,
            Self::Interrupted => 130,
        }
    }
}

impl From<ConfigError> for PlutoError {
    fn from(source: ConfigError) -> Self {
        Self::Config { source }
    }
}

impl From<SelectorError> for PlutoError {
    fn from(source: SelectorError) -> Self {
        Self::Selector { source }
    }
}

impl From<EvalError> for PlutoError {
    fn from(source: EvalError) -> Self {
        Self::Eval { source }
    }
}

impl From<SshError> for PlutoError {
    fn from(source: SshError) -> Self {
        Self::Ssh { source }
    }
}

impl From<EventError> for PlutoError {
    fn from(source: EventError) -> Self {
        Self::Event { source }
    }
}

impl From<OpsError> for PlutoError {
    fn from(source: OpsError) -> Self {
        Self::Ops { source }
    }
}

impl From<BuildError> for PlutoError {
    fn from(source: BuildError) -> Self {
        Self::Build { source }
    }
}

impl From<ActivateError> for PlutoError {
    fn from(source: ActivateError) -> Self {
        Self::Activate { source }
    }
}

impl From<AuditError> for PlutoError {
    fn from(source: AuditError) -> Self {
        Self::Audit { source }
    }
}

/// Errors encountered while reading or resolving user configuration.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum ConfigError {
    #[snafu(display("failed to read config file {path}: {source}", path = path.display()))]
    ReadFile {
        path: PathBuf,
        source: std::io::Error,
    },

    #[snafu(display("failed to parse TOML config {path}: {source}", path = path.display()))]
    ParseToml {
        path: PathBuf,
        source: toml::de::Error,
    },

    #[snafu(display("config include cycle detected at {path}", path = path.display()))]
    IncludeCycle { path: PathBuf },

    #[snafu(display("failed to resolve path {path}: {source}", path = path.display()))]
    Canonicalize {
        path: PathBuf,
        source: std::io::Error,
    },

    #[snafu(display("cannot expand '~' in path '{raw}': home directory is not set"))]
    MissingHome { raw: String },

    #[snafu(display("hive '{spec}' is neither an existing path nor a configured hive alias"))]
    UnknownHive { spec: String },
}

/// Errors encountered while parsing host or wave selectors.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum SelectorError {
    #[snafu(display("empty selector term in '{raw}'"))]
    EmptyTerm { raw: String },

    #[snafu(display("empty exclusion pattern in '{raw}'"))]
    EmptyExclusion { raw: String },

    #[snafu(display("empty tag pattern in '{raw}'"))]
    EmptyTag { raw: String },

    #[snafu(display("invalid glob pattern '{pattern}': {source}"))]
    InvalidGlob {
        pattern: String,
        source: globset::Error,
    },
}

/// Errors encountered while evaluating Nix hive metadata or jobs.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub))]
pub enum EvalError {
    #[snafu(display("failed to spawn '{program}': {source}"))]
    Spawn {
        program: String,
        source: std::io::Error,
    },

    #[snafu(display("'{program}' failed with exit status {code}: {stderr}"))]
    CommandFailed {
        program: String,
        code: i32,
        stderr: String,
    },

    #[snafu(display("failed to parse JSON from {context}: {source}"))]
    ParseJson {
        context: String,
        source: serde_json::Error,
    },

    #[snafu(display("invalid eval job line for '{attr}': missing 'out' output path"))]
    MissingOutOutput { attr: String },

    #[snafu(display("invalid eval job line: missing host name"))]
    MissingHostName,

    #[snafu(display("invalid option path '{path}': {detail}"))]
    InvalidOptionPath { path: String, detail: String },

    #[snafu(display("failed to serialize JSON output: {source}"))]
    SerializeJson { source: serde_json::Error },
}

/// Errors encountered during OpenSSH transport and command execution.
#[derive(Debug, Snafu)]
#[snafu(module(ssh), visibility(pub))]
pub enum SshError {
    #[snafu(display("failed to spawn ssh for '{host}': {source}"))]
    Spawn {
        host: String,
        source: std::io::Error,
    },

    #[snafu(display("failed to create ssh control directory {path}: {source}", path = path.display()))]
    ControlDir {
        path: PathBuf,
        source: std::io::Error,
    },

    #[snafu(display("ssh command on '{host}' timed out after {secs}s"))]
    Timeout { host: String, secs: u64 },

    #[snafu(display("ssh I/O error on '{host}': {source}"))]
    Io {
        host: String,
        source: std::io::Error,
    },

    #[snafu(display("ssh command on '{host}' failed with exit status {code}: {stderr}"))]
    CommandFailed {
        host: String,
        code: i32,
        stderr: String,
    },
}

/// Errors encountered by the event recorder and run log replay loader.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub))]
pub enum EventError {
    #[snafu(display("failed to create state directory {path}: {source}", path = path.display()))]
    CreateStateDir {
        path: PathBuf,
        source: std::io::Error,
    },

    #[snafu(display("failed to write run log {path}: {source}", path = path.display()))]
    WriteRunLog {
        path: PathBuf,
        source: std::io::Error,
    },

    #[snafu(display("run log '{spec}' not found"))]
    RunLogNotFound { spec: String },

    #[snafu(display("failed to read run log {path}: {source}", path = path.display()))]
    ReadRunLog {
        path: PathBuf,
        source: std::io::Error,
    },

    #[snafu(display("failed to parse run log {path} line {line}: {source}", path = path.display()))]
    ParseRunLog {
        path: PathBuf,
        line: usize,
        source: serde_json::Error,
    },
}

impl EventError {
    /// Returns the CLI exit code for this event error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::RunLogNotFound { .. } => 2,
            Self::CreateStateDir { .. } | Self::WriteRunLog { .. } | Self::ReadRunLog { .. } | Self::ParseRunLog { .. } => 1,
        }
    }
}

/// Errors encountered during fleet operations.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub))]
pub enum OpsError {
    #[snafu(display("no hives configured in ~/.config/pluto/config.toml"))]
    NoHivesConfigured,

    #[snafu(display("invalid duration '{raw}' (expected number with s, m, h, or d suffix)"))]
    InvalidDuration { raw: String },

    #[snafu(display("refusing to remove host locks without --force"))]
    UnlockRequiresForce,

    #[snafu(display(
        "local branch '{branch}' is {behind} commit(s) behind '{upstream}' (run 'git pull' or pass --force)"
    ))]
    RepoBehindUpstream {
        branch: String,
        upstream: String,
        behind: usize,
    },

    #[snafu(display(
        "NixOS release change detected on {count} host(s) ({hosts}); live activation across releases can break running services: run 'pluto apply boot' and reboot first, or pass --allow-release-upgrade"
    ))]
    ReleaseUpgradeRequiresConfirmation { count: usize, hosts: String },

    #[snafu(display("host '{host}' is locked by {holder}"))]
    LockHeld { host: String, holder: String },
}

impl OpsError {
    /// Returns the CLI exit code for this operation error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::NoHivesConfigured
            | Self::InvalidDuration { .. }
            | Self::UnlockRequiresForce
            | Self::RepoBehindUpstream { .. }
            | Self::ReleaseUpgradeRequiresConfirmation { .. } => 2,
            Self::LockHeld { .. } => 3,
        }
    }
}

/// Errors encountered during closure building and store transfers.
#[derive(Debug, Snafu)]
#[snafu(module(build), visibility(pub))]
pub enum BuildError {
    #[snafu(display(
        "no build target configured for host '{host}': set meta.builder and meta.attic, meta.buildLocal = true, deployment.buildOnTarget = true, or pass --build-on-target or --build-local"
    ))]
    MissingBuildConfig { host: String },

    #[snafu(display(
        "no remote builder configured for host '{host}' ({system}): set meta.builder, meta.buildLocal = true, deployment.buildOnTarget = true, or pass --build-on-target or --build-local"
    ))]
    MissingBuilder { host: String, system: String },

    #[snafu(display(
        "no attic cache configured for host '{host}': set meta.attic, meta.buildLocal = true, deployment.buildOnTarget = true, or pass --build-on-target or --build-local"
    ))]
    MissingAtticConfig { host: String },

    #[snafu(display("invalid builder SSH target '{uri}'"))]
    InvalidBuilderUri { uri: String },

    #[snafu(display("failed to spawn '{program}': {source}"))]
    Spawn {
        program: String,
        source: std::io::Error,
    },

    #[snafu(display("'{program}' failed during {context} (exit {code}): {stderr}"))]
    CommandFailed {
        program: String,
        context: String,
        code: i32,
        stderr: String,
    },

    #[snafu(display("{source}"))]
    Ssh { source: SshError },
}

impl BuildError {
    /// Returns the CLI exit code for this build error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::MissingBuildConfig { .. }
            | Self::MissingBuilder { .. }
            | Self::MissingAtticConfig { .. }
            | Self::InvalidBuilderUri { .. } => 2,
            Self::Spawn { .. } | Self::CommandFailed { .. } | Self::Ssh { .. } => 1,
        }
    }
}

impl From<SshError> for BuildError {
    fn from(source: SshError) -> Self {
        Self::Ssh { source }
    }
}

/// Errors encountered during remote host activation, checks, and rollback.
#[derive(Debug, Snafu)]
#[snafu(module(activate), visibility(pub))]
pub enum ActivateError {
    #[snafu(display("host '{host}' is locked by {holder}"))]
    LockHeld { host: String, holder: String },

    #[snafu(display(
        "insufficient space on /boot for '{host}': {avail_kib} KiB free, need {required_kib} KiB"
    ))]
    InsufficientBootSpace {
        host: String,
        avail_kib: u64,
        required_kib: u64,
    },

    #[snafu(display("failed to arm watchdog on '{host}': {detail}"))]
    WatchdogArmFailed { host: String, detail: String },

    #[snafu(display("activation failed on '{host}': {detail}"))]
    ActivationFailed { host: String, detail: String },

    #[snafu(display("rollback failed on '{host}': {detail}"))]
    RollbackFailed { host: String, detail: String },

    #[snafu(display("could not resolve target generation on '{host}': {detail}"))]
    GenerationNotFound { host: String, detail: String },

    #[snafu(display("{source}"))]
    Ssh { source: SshError },
}

impl ActivateError {
    /// Returns the CLI exit code for this activation error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::LockHeld { .. } => 3,
            Self::InsufficientBootSpace { .. }
            | Self::WatchdogArmFailed { .. }
            | Self::ActivationFailed { .. }
            | Self::RollbackFailed { .. }
            | Self::GenerationNotFound { .. }
            | Self::Ssh { .. } => 1,
        }
    }
}

impl From<SshError> for ActivateError {
    fn from(source: SshError) -> Self {
        Self::Ssh { source }
    }
}

/// Errors encountered during security posture and CVE auditing.
#[derive(Debug, Snafu)]
#[snafu(module(audit), visibility(pub))]
pub enum AuditError {
    #[snafu(display("grype is required for --cve scanning (install grype or add it to PATH)"))]
    MissingGrype,

    #[snafu(display("failed to spawn '{program}': {source}"))]
    Spawn {
        program: String,
        source: std::io::Error,
    },

    #[snafu(display("'{program}' failed with exit status {code}: {stderr}"))]
    CommandFailed {
        program: String,
        code: i32,
        stderr: String,
    },

    #[snafu(display("failed to parse JSON from {context}: {source}"))]
    ParseJson {
        context: String,
        source: serde_json::Error,
    },

    #[snafu(display("failed to read {path}: {source}", path = path.display()))]
    ReadFile {
        path: PathBuf,
        source: std::io::Error,
    },

    #[snafu(display("failed to write SBOM {path}: {source}", path = path.display()))]
    WriteSbom {
        path: PathBuf,
        source: std::io::Error,
    },

    #[snafu(display("failed to write audit output: {source}"))]
    WriteStdout { source: std::io::Error },

    #[snafu(display("invalid expiry date '{raw}' for suppression '{id}' (expected YYYY-MM-DD)"))]
    InvalidExpiryDate { id: String, raw: String },
}

impl AuditError {
    /// Returns the CLI exit code for this audit error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::MissingGrype | Self::InvalidExpiryDate { .. } => 2,
            Self::Spawn { .. }
            | Self::CommandFailed { .. }
            | Self::ParseJson { .. }
            | Self::ReadFile { .. }
            | Self::WriteSbom { .. }
            | Self::WriteStdout { .. } => 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_errors_to_documented_exit_codes() {
        assert_eq!(PlutoError::HostFailures { count: 2 }.exit_code(), 1);
        assert_eq!(
            PlutoError::WaveStopped {
                wave: 0,
                failed: 1,
                rolled_back: 1,
                max_failures: 0,
            }
            .exit_code(),
            1
        );
        assert_eq!(PlutoError::Aborted.exit_code(), 1);
        assert_eq!(PlutoError::DriftDetected { count: 3 }.exit_code(), 2);
        assert_eq!(PlutoError::AuditFindings { count: 2 }.exit_code(), 2);
        assert_eq!(
            PlutoError::Audit {
                source: AuditError::MissingGrype
            }
            .exit_code(),
            2
        );
        assert_eq!(
            PlutoError::Event {
                source: EventError::RunLogNotFound {
                    spec: "missing".into(),
                }
            }
            .exit_code(),
            2
        );
        assert_eq!(PlutoError::Eval { source: EvalError::MissingHostName }.exit_code(), 2);
        assert_eq!(
            PlutoError::Activate {
                source: ActivateError::LockHeld {
                    host: "h1".into(),
                    holder: "alice".into(),
                }
            }
            .exit_code(),
            3
        );
        assert_eq!(
            PlutoError::Ops {
                source: OpsError::LockHeld {
                    host: "h1".into(),
                    holder: "alice".into(),
                }
            }
            .exit_code(),
            3
        );
        assert_eq!(
            PlutoError::Ops {
                source: OpsError::ReleaseUpgradeRequiresConfirmation {
                    count: 1,
                    hosts: "web-01: 25.11 -> 26.05".into(),
                }
            }
            .exit_code(),
            2
        );
        assert_eq!(PlutoError::Interrupted.exit_code(), 130);
    }
}
