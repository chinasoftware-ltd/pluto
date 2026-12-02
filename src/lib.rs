/// Remote host activation, magic rollback, and locking protocol.
pub mod activate;
/// Fleet security posture, drift, SBOM generation, and CVE scanning.
pub mod audit;
/// Closure building, binary cache distribution, and build log fetching.
pub mod build;
/// Systemd baseline diffing, watchUnits soak, and custom health checks.
pub mod checks;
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
/// Sequential rollout wave scheduler, circuit breaker, and pause control.
pub mod wave;
