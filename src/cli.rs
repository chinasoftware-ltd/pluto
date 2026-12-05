use std::io::IsTerminal;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::audit::Severity;

/// Top-level CLI arguments for Pluto.
#[derive(Debug, Clone, Parser)]
#[command(name = "pluto", about = "NixOS fleet deployment tool for multi-repo hives")]
pub struct Cli {
    #[command(flatten)]
    pub target: TargetArgs,

    #[command(subcommand)]
    pub command: Command,
}

/// Global targeting and execution mode flags shared across subcommands.
#[derive(Debug, Clone, Default, Args)]
pub struct TargetArgs {
    #[arg(long, global = true, value_name = "SPEC")]
    pub on: Vec<String>,

    #[arg(long, global = true, value_delimiter = ',', value_name = "N")]
    pub wave: Vec<i32>,

    #[arg(short = 'H', long, global = true, value_name = "NAME|PATH")]
    pub hive: Option<String>,

    #[arg(long, global = true)]
    pub build_local: bool,

    #[arg(long, global = true)]
    pub build_on_target: bool,

    #[arg(long, global = true)]
    pub show_trace: bool,

    #[arg(short = 'i', long, global = true)]
    pub interactive: bool,

    #[arg(long, global = true, value_enum, value_name = "MODE")]
    pub output: Option<OutputMode>,

    #[arg(long, global = true)]
    pub no_color: bool,

    #[arg(short = 'v', long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,
}

impl TargetArgs {
    /// Resolves the CLI output mode (`plain`, `json`, or `tui`).
    pub fn effective_output(&self) -> OutputMode {
        if let Some(mode) = self.output {
            return mode;
        }
        if self.interactive {
            OutputMode::Tui
        } else {
            OutputMode::Plain
        }
    }

    /// Resolves the concrete frontend mode, using inline live output on interactive TTYs by default.
    pub fn effective_ui_mode(&self) -> UiMode {
        if let Some(mode) = self.output {
            return match mode {
                OutputMode::Tui => UiMode::Tui,
                OutputMode::Plain => UiMode::Plain,
                OutputMode::Json => UiMode::Json,
            };
        }
        if self.interactive {
            UiMode::Tui
        } else if std::io::stdout().is_terminal() {
            UiMode::Inline
        } else {
            UiMode::Plain
        }
    }
}

/// Output format selectable via `--output`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputMode {
    Tui,
    Plain,
    Json,
}

/// Concrete frontend rendering mode chosen for a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiMode {
    Tui,
    Inline,
    Plain,
    Json,
}

/// Subcommands supported by Pluto.
#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// Evaluate host systems or a specific NixOS option per host.
    Eval(EvalArgs),
    /// Inspect planned changes without mutating targets.
    Diff(DiffArgs),
    /// Evaluate and build closures without activating targets.
    Build(BuildArgs),
    /// Roll out configuration changes across waves.
    Apply(ApplyArgs),
    /// Roll hosts back to a previous generation.
    Rollback(RollbackArgs),
    /// Run a command across hosts.
    Exec(ExecArgs),
    /// Check fleet health, generations, and locks.
    Status(StatusArgs),
    /// Audit fleet security posture, drift, and package CVEs.
    Audit(AuditArgs),
    /// Inspect or clear host deployment locks.
    Locks(LocksArgs),
    /// Replay a saved run log.
    Replay(ReplayArgs),
}

/// Arguments for `pluto eval`.
#[derive(Debug, Clone, Args)]
pub struct EvalArgs {
    /// Optional NixOS option path to evaluate per host (e.g. networking.hostName).
    pub option: Option<String>,
}

/// Arguments for `pluto diff`.
#[derive(Debug, Clone, Args)]
pub struct DiffArgs {
    #[arg(long)]
    pub check: bool,

    #[arg(long)]
    pub eval_only: bool,

    #[arg(long)]
    pub full_diff: bool,
}

/// Arguments for `pluto build`.
#[derive(Debug, Clone, Args)]
pub struct BuildArgs {
    #[arg(long)]
    pub concurrency: Option<usize>,

    #[arg(long)]
    pub fail_fast: bool,
}

/// Arguments for `pluto apply`.
#[derive(Debug, Clone, Args)]
pub struct ApplyArgs {
    /// Activation mode (`switch`, `test`, `boot`, or `dry` / `dry-run`).
    #[arg(value_enum, default_value_t = ApplyAction::Switch, value_name = "MODE")]
    pub action: ApplyAction,

    #[arg(long)]
    pub concurrency: Option<usize>,

    /// Number of canary hosts in wave 0 (defaults to hive rollout.canary, 0 disables auto-canary).
    #[arg(long)]
    pub canary: Option<usize>,

    #[arg(long)]
    pub batch_size: Option<usize>,

    /// Allowed failures per wave after wave 0 before stopping (`N` or `unlimited`).
    #[arg(long, value_name = "N|unlimited")]
    pub max_failures: Option<MaxFailures>,

    #[arg(long)]
    pub pause_between_waves: bool,

    /// Redeploy unchanged hosts and bypass behind-upstream prompts (unreachable hosts still fail preflight on switch/test unless --allow-release-upgrade is set).
    #[arg(long)]
    pub force: bool,

    /// Allow live switch or test across a NixOS release change without interactive confirmation.
    #[arg(long)]
    pub allow_release_upgrade: bool,

    #[arg(long)]
    pub no_rollback: bool,
}

/// CLI value for `--max-failures` (`N` or `unlimited`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxFailures {
    Count(usize),
    Unlimited,
}

impl std::str::FromStr for MaxFailures {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("unlimited") {
            return Ok(Self::Unlimited);
        }
        s.parse::<usize>()
            .map(Self::Count)
            .map_err(|_| format!("expected a non-negative integer or 'unlimited', got '{s}'"))
    }
}

impl MaxFailures {
    /// Converts the CLI override into `Option<usize>` where `None` means unlimited.
    pub fn as_option(self) -> Option<usize> {
        match self {
            Self::Count(n) => Some(n),
            Self::Unlimited => None,
        }
    }
}

/// NixOS activation mode performed during `pluto apply`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ApplyAction {
    /// Activate now and update the default boot entry.
    Switch,
    /// Activate now without updating the boot entry.
    Test,
    /// Update the default boot entry without activating now.
    Boot,
    /// Build, copy, and run dry-activate without modifying hosts (alias: dry-run).
    #[value(name = "dry", alias = "dry-run")]
    DryRun,
}

/// Arguments for `pluto rollback`.
#[derive(Debug, Clone, Args)]
pub struct RollbackArgs {
    #[arg(long)]
    pub generation: Option<u64>,

    #[arg(long)]
    pub concurrency: Option<usize>,
}

/// Arguments for `pluto exec`.
#[derive(Debug, Clone, Args)]
pub struct ExecArgs {
    #[arg(long)]
    pub concurrency: Option<usize>,

    #[arg(long)]
    pub timeout: Option<u64>,

    #[arg(long)]
    pub sudo: bool,

    #[arg(required = true, last = true)]
    pub command: Vec<String>,
}

/// Arguments for `pluto status`.
#[derive(Debug, Clone, Args)]
pub struct StatusArgs {
    #[arg(long)]
    pub checks: bool,

    #[arg(long)]
    pub all_hives: bool,
}

/// Arguments for `pluto audit`.
#[derive(Debug, Clone, Args)]
pub struct AuditArgs {
    #[arg(long)]
    pub live: bool,

    #[arg(long)]
    pub cve: bool,

    #[arg(long)]
    pub only_fixed: bool,

    #[arg(long)]
    pub fix: bool,

    #[arg(long)]
    pub all_hives: bool,

    #[arg(long, value_name = "DAYS")]
    pub max_lock_age: Option<u64>,

    #[arg(long, value_name = "DAYS")]
    pub max_generation_age: Option<u64>,

    #[arg(long, value_enum, value_name = "LEVEL")]
    pub min_severity: Option<Severity>,

    #[arg(long, value_enum, value_name = "LEVEL")]
    pub fail_on: Option<Severity>,

    #[arg(long, value_name = "PATH")]
    pub export_sbom: Option<PathBuf>,
}

/// Arguments for `pluto locks`.
#[derive(Debug, Clone, Args)]
pub struct LocksArgs {
    #[command(subcommand)]
    pub action: Option<LocksAction>,

    #[arg(long, value_name = "DUR")]
    pub stale_after: Option<String>,
}

/// Subcommands for `pluto locks`.
#[derive(Debug, Clone, Subcommand)]
pub enum LocksAction {
    List,
    Unlock {
        #[arg(long)]
        force: bool,
    },
}

/// Arguments for `pluto replay`.
#[derive(Debug, Clone, Args)]
pub struct ReplayArgs {
    pub run: String,

    #[arg(long, value_enum, default_value_t = ReplaySpeed::Realtime)]
    pub speed: ReplaySpeed,
}

/// Playback speed for `pluto replay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReplaySpeed {
    #[value(name = "1x")]
    Realtime,
    Instant,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_eval_with_and_without_option_path() {
        let sys = Cli::try_parse_from(["pluto", "eval", "--on", "nuc-01"]).unwrap();
        assert_eq!(sys.target.on, vec!["nuc-01"]);
        assert!(matches!(sys.command, Command::Eval(EvalArgs { option: None })));

        let opt = Cli::try_parse_from([
            "pluto",
            "eval",
            "networking.hostName",
            "--output",
            "json",
        ])
        .unwrap();
        assert_eq!(opt.target.output, Some(OutputMode::Json));
        match opt.command {
            Command::Eval(args) => assert_eq!(args.option.as_deref(), Some("networking.hostName")),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_diff_and_build_with_selectors_and_hive() {
        let cli = Cli::try_parse_from([
            "pluto",
            "diff",
            "--hive",
            "./tests/fixtures/hive",
            "--on",
            "@canary,!raspi-01",
            "--wave",
            "0,1",
            "--eval-only",
            "--full-diff",
            "--check",
            "--output",
            "json",
        ])
        .unwrap();

        assert_eq!(cli.target.hive.as_deref(), Some("./tests/fixtures/hive"));
        assert_eq!(cli.target.on, vec!["@canary,!raspi-01"]);
        assert_eq!(cli.target.wave, vec![0, 1]);
        assert_eq!(cli.target.output, Some(OutputMode::Json));
        assert_eq!(cli.target.effective_ui_mode(), UiMode::Json);

        match cli.command {
            Command::Diff(args) => {
                assert!(args.eval_only);
                assert!(args.full_diff);
                assert!(args.check);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let bld = Cli::try_parse_from(["pluto", "build", "--concurrency", "4", "--fail-fast"])
            .unwrap();
        match bld.command {
            Command::Build(args) => {
                assert_eq!(args.concurrency, Some(4));
                assert!(args.fail_fast);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_apply_modes_and_flags() {
        let default_apply = Cli::try_parse_from(["pluto", "apply", "--on", "nuc-01"]).unwrap();
        assert_eq!(default_apply.target.on, vec!["nuc-01"]);
        assert!(matches!(
            default_apply.command,
            Command::Apply(ApplyArgs {
                action: ApplyAction::Switch,
                allow_release_upgrade: false,
                ..
            })
        ));

        for (raw, expected) in [
            ("switch", ApplyAction::Switch),
            ("test", ApplyAction::Test),
            ("boot", ApplyAction::Boot),
            ("dry", ApplyAction::DryRun),
            ("dry-run", ApplyAction::DryRun),
        ] {
            let after = Cli::try_parse_from(["pluto", "apply", raw, "--on", "nuc-01", "--force"])
                .unwrap();
            assert_eq!(after.target.on, vec!["nuc-01"]);
            match after.command {
                Command::Apply(args) => {
                    assert_eq!(args.action, expected);
                    assert!(args.force);
                }
                other => panic!("unexpected command: {other:?}"),
            }

            let before = Cli::try_parse_from(["pluto", "apply", "--on", "nuc-01", raw, "--force"])
                .unwrap();
            assert_eq!(before.target.on, vec!["nuc-01"]);
            match before.command {
                Command::Apply(args) => {
                    assert_eq!(args.action, expected);
                    assert!(args.force);
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }

        assert!(Cli::try_parse_from(["pluto", "apply", "invalid-mode"]).is_err());
        assert!(Cli::try_parse_from(["pluto", "apply", "--action", "test"]).is_err());
        assert!(Cli::try_parse_from(["pluto", "apply", "--fail-fast"]).is_err());
        assert!(Cli::try_parse_from(["pluto", "apply", "--max-failures", "nope"]).is_err());
        assert!(Cli::try_parse_from(["pluto", "apply", "--max-failures", "-1"]).is_err());

        let unlimited = Cli::try_parse_from(["pluto", "apply", "--max-failures", "unlimited"])
            .unwrap();
        match unlimited.command {
            Command::Apply(args) => assert_eq!(args.max_failures, Some(MaxFailures::Unlimited)),
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "pluto",
            "apply",
            "test",
            "--concurrency",
            "8",
            "--canary",
            "2",
            "--batch-size",
            "10",
            "--max-failures",
            "1",
            "--pause-between-waves",
            "--force",
            "--allow-release-upgrade",
            "--no-rollback",
            "--build-local",
            "--build-on-target",
            "--show-trace",
        ])
        .unwrap();

        assert!(cli.target.build_local);
        assert!(cli.target.build_on_target);
        assert!(cli.target.show_trace);

        match cli.command {
            Command::Apply(args) => {
                assert_eq!(args.action, ApplyAction::Test);
                assert_eq!(args.concurrency, Some(8));
                assert_eq!(args.canary, Some(2));
                assert_eq!(args.batch_size, Some(10));
                assert_eq!(args.max_failures, Some(MaxFailures::Count(1)));
                assert!(args.pause_between_waves);
                assert!(args.force);
                assert!(args.allow_release_upgrade);
                assert!(args.no_rollback);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_rollback_exec_status_locks_and_replay() {
        let rb = Cli::try_parse_from(["pluto", "rollback", "--generation", "42", "--concurrency", "4"])
            .unwrap();
        assert!(matches!(
            rb.command,
            Command::Rollback(RollbackArgs {
                generation: Some(42),
                concurrency: Some(4)
            })
        ));

        let ex = Cli::try_parse_from([
            "pluto", "exec", "--sudo", "--timeout", "30", "--", "systemctl", "status",
        ])
        .unwrap();
        match ex.command {
            Command::Exec(args) => {
                assert!(args.sudo);
                assert_eq!(args.timeout, Some(30));
                assert_eq!(args.command, vec!["systemctl", "status"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let st = Cli::try_parse_from(["pluto", "status", "--checks", "--all-hives"]).unwrap();
        assert!(matches!(
            st.command,
            Command::Status(StatusArgs {
                checks: true,
                all_hives: true
            })
        ));

        let au = Cli::try_parse_from([
            "pluto",
            "audit",
            "--live",
            "--cve",
            "--only-fixed",
            "--fix",
            "--all-hives",
            "--max-lock-age",
            "14",
            "--max-generation-age",
            "21",
            "--min-severity",
            "medium",
            "--fail-on",
            "high",
            "--export-sbom",
            "/tmp/fleet.cdx.json",
        ])
        .unwrap();
        match au.command {
            Command::Audit(args) => {
                assert!(args.live);
                assert!(args.cve);
                assert!(args.only_fixed);
                assert!(args.fix);
                assert!(args.all_hives);
                assert_eq!(args.max_lock_age, Some(14));
                assert_eq!(args.max_generation_age, Some(21));
                assert_eq!(args.min_severity, Some(Severity::Medium));
                assert_eq!(args.fail_on, Some(Severity::High));
                assert_eq!(args.export_sbom, Some(PathBuf::from("/tmp/fleet.cdx.json")));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let lk = Cli::try_parse_from(["pluto", "locks", "--stale-after", "1h", "unlock", "--force"])
            .unwrap();
        assert!(matches!(
            lk.command,
            Command::Locks(LocksArgs {
                action: Some(LocksAction::Unlock { force: true }),
                stale_after: Some(_),
            })
        ));

        let rp = Cli::try_parse_from(["pluto", "-i", "replay", "run-123", "--speed", "instant"]).unwrap();
        assert!(rp.target.interactive);
        assert_eq!(rp.target.effective_output(), OutputMode::Tui);
        assert_eq!(TargetArgs::default().effective_output(), OutputMode::Plain);
        match rp.command {
            Command::Replay(args) => {
                assert_eq!(args.run, "run-123");
                assert_eq!(args.speed, ReplaySpeed::Instant);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
