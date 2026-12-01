use std::collections::BTreeMap;
use std::process::ExitCode;

use clap::Parser;
use serde::Serialize;
use snafu::ResultExt;
use tracing::warn;
use tracing_subscriber::EnvFilter;

use pluto::cli::{Cli, Command, OutputMode, PlanArgs};
use pluto::config::{BuilderSpec, HiveMeta, NodeMeta, UserConfig};
use pluto::error::{PlutoError, SerializeJsonSnafu};
use pluto::eval::NixEvaluator;
use pluto::events::{EventBus, RunRecorder, generate_run_id};
use pluto::ops::{OpsContext, apply, exec, locks, rollback, status};
use pluto::selector::HostSelector;
use pluto::ui::run_event_consumer;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvalPlanOutput<'a> {
    hive: &'a str,
    total_hosts: usize,
    selected_hosts: usize,
    waves: BTreeMap<i32, Vec<EvalPlanHost<'a>>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvalPlanHost<'a> {
    name: &'a str,
    host: &'a str,
    system: &'a str,
    build_mode: &'static str,
    builder: Option<&'a str>,
    tags: &'a [String],
}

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
            run_plan_eval_only(&cli, flake_ref).await
        }
        Command::Plan(_) => Err(PlutoError::UnimplementedCommand {
            command: "plan (full build/diff)",
        }),
        Command::Status(_)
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

async fn run_plan_eval_only(cli: &Cli, flake_ref: &str) -> Result<(), PlutoError> {
    let evaluator = NixEvaluator::new();
    let hive_meta = evaluator.load_hive_meta(flake_ref).await?;
    let node_meta = evaluator.load_node_meta(flake_ref).await?;

    let selector = HostSelector::parse(&cli.target.on, &cli.target.wave)?;
    let selected = selector.filter(&node_meta);

    let waves = group_by_wave(cli, &hive_meta, &selected);
    let output = EvalPlanOutput {
        hive: &hive_meta.name,
        total_hosts: node_meta.len(),
        selected_hosts: selected.len(),
        waves,
    };

    match cli.target.effective_output() {
        OutputMode::Json => {
            let json = serde_json::to_string_pretty(&output).context(SerializeJsonSnafu)?;
            println!("{json}");
        }
        OutputMode::Plain | OutputMode::Tui => print_eval_plan(&output),
    }

    Ok(())
}

fn group_by_wave<'a>(
    cli: &Cli,
    hive_meta: &'a HiveMeta,
    selected: &[(&'a str, &'a NodeMeta)],
) -> BTreeMap<i32, Vec<EvalPlanHost<'a>>> {
    let mut waves: BTreeMap<i32, Vec<EvalPlanHost<'a>>> = BTreeMap::new();
    for &(name, meta) in selected {
        let (build_mode, builder) = resolve_build_mode(cli, hive_meta, meta);
        waves.entry(meta.wave).or_default().push(EvalPlanHost {
            name,
            host: &meta.host,
            system: &meta.system,
            build_mode,
            builder,
            tags: &meta.tags,
        });
    }
    waves
}

fn resolve_build_mode<'a>(
    cli: &Cli,
    hive_meta: &'a HiveMeta,
    meta: &NodeMeta,
) -> (&'static str, Option<&'a str>) {
    if cli.target.local && cli.target.direct {
        return ("local-direct", None);
    }
    if cli.target.build_on_target || meta.build_on_target {
        return ("on-target", None);
    }
    let builder = hive_meta
        .builder
        .as_ref()
        .and_then(|b| b.for_system(&meta.system))
        .map(BuilderSpec::uri);
    ("remote-builder", builder)
}

fn print_eval_plan(output: &EvalPlanOutput<'_>) {
    println!(
        "Hive: {} ({} of {} hosts selected)",
        output.hive, output.selected_hosts, output.total_hosts
    );
    if output.waves.is_empty() {
        println!("No hosts matched the selector.");
        return;
    }

    for (wave, hosts) in &output.waves {
        println!("\nWave {wave} ({} hosts):", hosts.len());
        for host in hosts {
            let tags = if host.tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", host.tags.join(", "))
            };
            let builder_note = host
                .builder
                .map(|b| format!(" via {b}"))
                .unwrap_or_default();
            println!(
                "  {} ({}) {} {}{}{}",
                host.name, host.host, host.system, host.build_mode, builder_note, tags
            );
        }
    }
}
