use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use clap::Parser;
use tokio::sync::{Notify, mpsc};
use tracing::warn;
use tracing_subscriber::EnvFilter;

use pluto::cli::{Cli, Command, DiffArgs, OutputMode, UiMode};
use pluto::config::UserConfig;
use pluto::error::PlutoError;
use pluto::eval::NixEvaluator;
use pluto::events::{ControlMsg, EventBus, RunRecorder, generate_run_id};
use pluto::ops::{
    OpsContext, apply, audit, build, diff, eval as eval_op, exec, locks, replay, rollback, status,
};
use pluto::ui::{
    InlineConsumerConfig, TuiConsumerConfig, run_event_consumer, run_inline_consumer,
    run_tui_consumer, ui_pause_channel,
};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(&cli);

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if !is_already_rendered(&err) {
                eprintln!("error: {err}");
            }
            ExitCode::from(err.exit_code() as u8)
        }
    }
}

fn is_already_rendered(err: &PlutoError) -> bool {
    matches!(
        err,
        PlutoError::HostFailures { .. }
            | PlutoError::EvalFailures { .. }
            | PlutoError::WaveStopped { .. }
            | PlutoError::Aborted
            | PlutoError::DriftDetected { .. }
            | PlutoError::AuditFindings { .. }
            | PlutoError::Interrupted
            | PlutoError::Activate { .. }
    )
}

fn init_tracing(cli: &Cli) {
    if matches!(cli.target.effective_ui_mode(), UiMode::Tui | UiMode::Inline) {
        return;
    }

    let default_level = match cli.target.verbose {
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
        Command::Audit(args) if args.all_hives => None,
        Command::Replay(_) => None,
        _ => Some(user_cfg.resolve_hive(cli.target.hive.as_deref())?),
    };

    match &cli.command {
        Command::Eval(args) => {
            let flake_ref = &hive_ref.expect("hive resolved").flake_ref;
            eval_op::run_eval(&cli.target, &user_cfg, flake_ref, args).await
        }
        Command::Audit(args) => {
            let flake_ref = hive_ref.map(|h| h.flake_ref);
            audit::run_audit(&cli.target, &user_cfg, flake_ref.as_deref(), args).await
        }
        Command::Diff(DiffArgs {
            eval_only: true, ..
        }) => {
            let flake_ref = &hive_ref.expect("hive resolved").flake_ref;
            diff::run_diff_eval_only(&cli.target, flake_ref).await
        }
        Command::Apply(args) => {
            let flake_ref = hive_ref.map(|h| h.flake_ref).unwrap_or_default();
            apply::confirm_upstream_synced(&cli.target, &flake_ref, args).await?;
            run_with_bus(&cli, &user_cfg, &flake_ref).await
        }
        Command::Diff(_)
        | Command::Build(_)
        | Command::Status(_)
        | Command::Locks(_)
        | Command::Exec(_)
        | Command::Rollback(_)
        | Command::Replay(_) => {
            let flake_ref = hive_ref.map(|h| h.flake_ref).unwrap_or_default();
            run_with_bus(&cli, &user_cfg, &flake_ref).await
        }
    }
}

async fn run_with_bus(
    cli: &Cli,
    user_config: &UserConfig,
    flake_ref: &str,
) -> Result<(), PlutoError> {
    let is_replay = matches!(&cli.command, Command::Replay(_));
    let run_id = generate_run_id();
    let recorder = if is_replay {
        None
    } else {
        match RunRecorder::create(&run_id) {
            Ok(rec) => Some(rec),
            Err(err) => {
                warn!("run log recording disabled: {err}");
                None
            }
        }
    };

    let no_color =
        cli.target.no_color || std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let ui_mode = cli.target.effective_ui_mode();
    let (tx, rx) = EventBus::channel();
    let shutdown = Arc::new(Notify::new());

    let (control_tx, control_rx) = if ui_mode == UiMode::Tui {
        let (ctx_tx, ctx_rx) = mpsc::channel::<ControlMsg>(32);
        (Some(ctx_tx), Some(ctx_rx))
    } else {
        (None, None)
    };

    let (ui_pause_handle, ui_pause_rx) = if matches!(ui_mode, UiMode::Inline | UiMode::Plain) {
        let (handle, pause_rx) = ui_pause_channel();
        (Some(handle), Some(pause_rx))
    } else {
        (None, None)
    };

    let consumer = match ui_mode {
        UiMode::Tui => {
            let tui_cfg = TuiConsumerConfig {
                no_color,
                is_replay,
                run_id: Some(run_id.clone()),
                recorder,
                control_tx,
                shutdown: Arc::clone(&shutdown),
            };
            tokio::spawn(run_tui_consumer(rx, tui_cfg))
        }
        UiMode::Inline => {
            let inline_cfg = InlineConsumerConfig {
                no_color,
                is_replay,
                run_id: Some(run_id.clone()),
                recorder,
                pause: ui_pause_rx,
            };
            run_inline_consumer(rx, inline_cfg)
        }
        UiMode::Plain => run_event_consumer(rx, OutputMode::Plain, no_color, recorder, ui_pause_rx),
        UiMode::Json => run_event_consumer(rx, OutputMode::Json, no_color, recorder, None),
    };

    let evaluator = NixEvaluator::from_target(&cli.target);
    let op_result = {
        let ctx = OpsContext {
            target: &cli.target,
            user_config,
            evaluator: &evaluator,
            events: tx,
            run_id: &run_id,
            control_rx: Mutex::new(control_rx),
            shutdown: Arc::clone(&shutdown),
            ui_pause: ui_pause_handle,
        };
        match &cli.command {
            Command::Eval(_) => unreachable!("eval runs directly without event bus"),
            Command::Audit(_) => unreachable!("audit runs directly without event bus"),
            Command::Diff(args) => diff::run_diff(&ctx, flake_ref, args).await,
            Command::Build(args) => build::run_build(&ctx, flake_ref, args).await,
            Command::Status(args) => status::run_status(&ctx, flake_ref, args).await,
            Command::Locks(args) => locks::run_locks(&ctx, flake_ref, args).await,
            Command::Exec(args) => exec::run_exec(&ctx, flake_ref, args).await,
            Command::Apply(args) => apply::run_apply(&ctx, flake_ref, args).await,
            Command::Rollback(args) => rollback::run_rollback(&ctx, flake_ref, args).await,
            Command::Replay(args) => replay::run_replay(&ctx, args).await,
        }
    };

    let _ = consumer.await;
    op_result
}
