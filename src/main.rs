use std::process::ExitCode;

use clap::Parser;
use tracing::warn;
use tracing_subscriber::EnvFilter;

use pluto::cli::{Cli, Command, PlanArgs};
use pluto::config::UserConfig;
use pluto::error::PlutoError;
use pluto::eval::NixEvaluator;
use pluto::events::{EventBus, RunRecorder, generate_run_id};
use pluto::ops::{OpsContext, apply, exec, locks, plan, rollback, status};
use pluto::ui::run_event_consumer;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.target.verbose);

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(err.exit_code() as u8)
        }
    }
}

fn init_tracing(verbosity: u8) {
    let default_level = match verbosity {
        0 => "warn",
        1 => "info",
        _ => "debug",
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

async fn run(cli: Cli) -> Result<(), PlutoError> {
    let user_cfg = UserConfig::load_default()?;
    let hive_ref = match &cli.command {
        Command::Status(args) if args.all_hives => None,
        _ => Some(user_cfg.resolve_hive(cli.target.hive.as_deref())?),
    };

    match &cli.command {
        Command::Plan(PlanArgs {
            eval_only: true, ..
        }) => {
            let flake_ref = &hive_ref.expect("hive resolved").flake_ref;
            plan::run_plan_eval_only(&cli.target, flake_ref).await
        }
        Command::Plan(_)
        | Command::Status(_)
        | Command::Locks(_)
        | Command::Exec(_)
        | Command::Apply(_)
        | Command::Rollback(_) => {
            let flake_ref = hive_ref.map(|h| h.flake_ref).unwrap_or_default();
            run_with_bus(&cli, &user_cfg, &flake_ref).await
        }
        Command::Replay(_) => Err(PlutoError::UnimplementedCommand { command: "replay" }),
    }
}

async fn run_with_bus(
    cli: &Cli,
    user_config: &UserConfig,
    flake_ref: &str,
) -> Result<(), PlutoError> {
    let run_id = generate_run_id();
    let recorder = match RunRecorder::create(&run_id) {
        Ok(rec) => Some(rec),
        Err(err) => {
            warn!("run log recording disabled: {err}");
            None
        }
    };
    let no_color =
        cli.target.no_color || std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let (tx, rx) = EventBus::channel();
    let consumer = run_event_consumer(rx, cli.target.effective_output(), no_color, recorder);
    let evaluator = NixEvaluator::new();

    let result = {
        let ctx = OpsContext {
            target: &cli.target,
            user_config,
            evaluator: &evaluator,
            events: tx,
            run_id: &run_id,
        };
        match &cli.command {
            Command::Plan(args) => plan::run_plan(&ctx, flake_ref, args).await,
            Command::Status(args) => status::run_status(&ctx, flake_ref, args).await,
            Command::Locks(args) => locks::run_locks(&ctx, flake_ref, args).await,
            Command::Exec(args) => exec::run_exec(&ctx, flake_ref, args).await,
            Command::Apply(args) => apply::run_apply(&ctx, flake_ref, args).await,
            Command::Rollback(args) => rollback::run_rollback(&ctx, flake_ref, args).await,
            _ => unreachable!("handled by caller"),
        }
    };

    let _ = consumer.await;
    result
}
