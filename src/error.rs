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

    #[snafu(display("command '{command}' is not implemented yet"))]
    UnimplementedCommand { command: &'static str },
}

impl PlutoError {
    /// Returns the process exit code corresponding to this error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Config { .. } | Self::Selector { .. } | Self::Eval { .. } => 2,
            Self::UnimplementedCommand { .. } => 2,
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

    #[snafu(display("failed to serialize JSON output: {source}"))]
    SerializeJson { source: serde_json::Error },
}
