/// Command-line interface definitions and argument parsing.
pub mod cli;
/// User and hive configuration models and loaders.
pub mod config;
/// Structured error types and exit codes.
pub mod error;
/// Nix hive metadata and `nix-eval-jobs` evaluation runner.
pub mod eval;
/// Host and wave selector parsing and matching.
pub mod selector;
