/// Command-line interface definitions and argument parsing.
pub mod cli;
/// User and hive configuration models and loaders.
pub mod config;
/// Structured error types and exit codes.
pub mod error;
/// Nix hive metadata and `nix-eval-jobs` evaluation runner.
pub mod eval;
/// Unidirectional event bus, JSONL run recorder, and state reducer.
pub mod events;
/// Fleet operations for status, locks, and ad-hoc command execution.
pub mod ops;
/// Host and wave selector parsing and matching.
pub mod selector;
/// OpenSSH transport wrapper with multiplexing, auth serialization, and implicit sudo.
pub mod ssh;
/// Frontend output consumers and renderers.
pub mod ui;
