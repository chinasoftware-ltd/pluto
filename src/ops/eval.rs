use std::collections::BTreeMap;
use std::fmt::Write;
use std::io::IsTerminal;

use serde::Serialize;
use snafu::ResultExt;

use crate::cli::{EvalArgs, OutputMode, TargetArgs};
use crate::config::UserConfig;
use crate::error::{PlutoError, SerializeJsonSnafu};
use crate::eval::{EvalOptions, EvalReport, NixEvaluator, OptionEvalResult};
use crate::selector::HostSelector;

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum SystemEvalJson<'a> {
    Ok {
        #[serde(rename = "drvPath")]
        drv_path: &'a str,
        #[serde(rename = "outPath")]
        out_path: &'a str,
        system: &'a str,
    },
    Err {
        error: &'a str,
    },
}

struct EvalRunCtx<'a> {
    evaluator: &'a NixEvaluator,
    user_config: &'a UserConfig,
    target: &'a TargetArgs,
    flake_ref: &'a str,
    no_color: bool,
}

/// Evaluates selected host systems or a specific NixOS option path per host.
pub async fn run_eval(
    target: &TargetArgs,
    user_config: &UserConfig,
    flake_ref: &str,
    args: &EvalArgs,
) -> Result<(), PlutoError> {
    let evaluator = NixEvaluator::from_target(target);
    let selector = HostSelector::parse(&target.on, &target.wave)?;
    let (_, node_meta) = evaluator
        .load_node_meta_for_selector(flake_ref, &selector)
        .await?;
    let selected = selector.filter(&node_meta);
    let selected_names: Vec<String> = selected.iter().map(|(n, _)| (*n).to_string()).collect();

    let no_color = target.no_color
        || std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
        || !std::io::stdout().is_terminal();

    if selected_names.is_empty() {
        match target.effective_output() {
            OutputMode::Json => println!("{{}}"),
            OutputMode::Plain | OutputMode::Tui => println!("No hosts matched the selector."),
        }
        return Ok(());
    }

    let ctx = EvalRunCtx {
        evaluator: &evaluator,
        user_config,
        target,
        flake_ref,
        no_color,
    };

    match args.option.as_deref() {
        Some(option) => run_option_eval(&ctx, &selected_names, option).await,
        None => run_system_eval(&ctx, selected_names).await,
    }
}

async fn run_system_eval(ctx: &EvalRunCtx<'_>, selected_hosts: Vec<String>) -> Result<(), PlutoError> {
    let report = ctx
        .evaluator
        .evaluate_jobs(&EvalOptions {
            flake_ref: ctx.flake_ref.to_string(),
            workers: ctx.user_config.eval.workers,
            max_memory_mb: ctx.user_config.eval.max_memory_mb,
            selected_hosts,
        })
        .await?;

    match ctx.target.effective_output() {
        OutputMode::Json => {
            let mut entries = BTreeMap::new();
            for (host, job) in &report.jobs {
                entries.insert(
                    host.as_str(),
                    SystemEvalJson::Ok {
                        drv_path: &job.drv_path,
                        out_path: &job.out_path,
                        system: &job.system,
                    },
                );
            }
            for (host, error) in &report.errors {
                entries.insert(host.as_str(), SystemEvalJson::Err { error });
            }
            let json = serde_json::to_string_pretty(&entries).context(SerializeJsonSnafu)?;
            println!("{json}");
        }
        OutputMode::Plain | OutputMode::Tui => {
            print!("{}", format_system_eval_output(&report, ctx.no_color));
        }
    }

    if !report.errors.is_empty() {
        return Err(PlutoError::EvalFailures {
            count: report.errors.len(),
        });
    }
    Ok(())
}

async fn run_option_eval(
    ctx: &EvalRunCtx<'_>,
    selected_hosts: &[String],
    option: &str,
) -> Result<(), PlutoError> {
    let results = ctx
        .evaluator
        .evaluate_option(ctx.flake_ref, selected_hosts, option)
        .await?;
    let all_missing = !results.is_empty()
        && results
            .values()
            .all(|res| matches!(res, OptionEvalResult::Missing { .. }));

    if all_missing {
        let missing_attr = results
            .values()
            .find_map(|res| match res {
                OptionEvalResult::Missing { attr } => Some(attr.as_str()),
                OptionEvalResult::Value(_) => None,
            })
            .unwrap_or(option);
        let msg = format!("option '{option}' not found on selected hosts (missing '{missing_attr}')");
        eprintln!("{}", paint(&format!("✗ {msg}"), "31", ctx.no_color));
        return Err(PlutoError::EvalFailures {
            count: results.len(),
        });
    }

    match ctx.target.effective_output() {
        OutputMode::Json => {
            let mut map = BTreeMap::new();
            for (host, res) in &results {
                if let OptionEvalResult::Value(val) = res {
                    map.insert(host.as_str(), val);
                }
            }
            let json = serde_json::to_string_pretty(&map).context(SerializeJsonSnafu)?;
            println!("{json}");
        }
        OutputMode::Plain | OutputMode::Tui => {
            print!("{}", format_option_eval_output(&results, ctx.no_color));
        }
    }

    Ok(())
}

/// Formats evaluated host systems for plain terminal output.
pub fn format_system_eval_output(report: &EvalReport, no_color: bool) -> String {
    let mut out = String::new();
    let hosts: Vec<&str> = report
        .jobs
        .keys()
        .chain(report.errors.keys())
        .map(String::as_str)
        .collect();
    let host_width = hosts.iter().map(|h| h.len()).max().unwrap_or(4);

    for host in hosts {
        let pad = " ".repeat(host_width.saturating_sub(host.len()));
        if let Some(job) = report.jobs.get(host) {
            let icon = paint("✓", "32", no_color);
            let name = paint(host, "1", no_color);
            let sys = paint(&format!("({})", job.system), "2", no_color);
            let _ = writeln!(out, "  {icon} {name}{pad}  {}  {sys}", job.out_path);
        } else {
            let icon = paint("✗", "31", no_color);
            let name = paint(host, "1;31", no_color);
            let status = paint("failed", "31", no_color);
            let _ = writeln!(out, "  {icon} {name}{pad}  {status}");
        }
    }

    if !report.errors.is_empty() {
        out.push('\n');
        for (host, err) in &report.errors {
            let icon = paint("✗", "31", no_color);
            let name = paint(host, "1;31", no_color);
            let body = paint(err, "31", no_color);
            let _ = writeln!(out, "{icon} {name}: {body}");
        }
    }

    out
}

/// Formats per-host NixOS option values for plain terminal output.
pub fn format_option_eval_output(
    results: &BTreeMap<String, OptionEvalResult>,
    no_color: bool,
) -> String {
    let mut out = String::new();
    let inline_map: BTreeMap<&str, Option<String>> = results
        .iter()
        .map(|(host, res)| {
            let inline = match res {
                OptionEvalResult::Value(v) => format_inline_value(v),
                OptionEvalResult::Missing { .. } => Some(paint("(not set)", "2", no_color)),
            };
            (host.as_str(), inline)
        })
        .collect();

    let all_inline = inline_map.values().all(Option::is_some);
    let host_width = results.keys().map(String::len).max().unwrap_or(4);

    if all_inline {
        for (host, val) in inline_map {
            let pad = " ".repeat(host_width.saturating_sub(host.len()));
            let name = paint(host, "1", no_color);
            let rendered = val.expect("all values inline");
            let _ = writeln!(out, "{name}{pad}  {rendered}");
        }
        return out;
    }

    for (host, res) in results {
        let name = paint(host, "1", no_color);
        match res {
            OptionEvalResult::Missing { .. } => {
                let _ = writeln!(out, "{name}: {}", paint("(not set)", "2", no_color));
            }
            OptionEvalResult::Value(v) => {
                if let Some(inline) = format_inline_value(v) {
                    let _ = writeln!(out, "{name}: {inline}");
                } else {
                    let _ = writeln!(out, "{name}:");
                    let pretty = serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string());
                    for line in pretty.lines() {
                        let _ = writeln!(out, "  {line}");
                    }
                }
            }
        }
    }

    out
}

fn format_inline_value(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) if !s.is_empty() && !s.contains('\n') => Some(s.clone()),
        serde_json::Value::String(s) if s.is_empty() => Some("\"\"".to_string()),
        serde_json::Value::String(_) => None,
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            Some(value.to_string())
        }
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            let compact = serde_json::to_string(value).ok()?;
            if compact.len() <= 72 {
                Some(compact)
            } else {
                None
            }
        }
    }
}

fn paint(text: &str, code: &str, no_color: bool) -> String {
    if no_color {
        text.to_string()
    } else {
        format!("\x1b[{code}m{text}\x1b[0m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::EvaluatedHost;
    use serde_json::json;

    #[test]
    fn formats_system_eval_success_and_errors() {
        let mut report = EvalReport::default();
        report.jobs.insert(
            "nuc-01".to_string(),
            EvaluatedHost {
                host: "nuc-01".to_string(),
                drv_path: "/nix/store/a.drv".to_string(),
                out_path: "/nix/store/a-nixos-system-nuc-01".to_string(),
                system: "x86_64-linux".to_string(),
            },
        );
        report
            .errors
            .insert("broken-01".to_string(), "attribute 'foo' missing".to_string());

        let text = format_system_eval_output(&report, true);
        assert!(text.contains("✓ nuc-01"));
        assert!(text.contains("/nix/store/a-nixos-system-nuc-01"));
        assert!(text.contains("(x86_64-linux)"));
        assert!(text.contains("✗ broken-01  failed"));
        assert!(text.contains("✗ broken-01: attribute 'foo' missing"));
    }

    #[test]
    fn formats_scalar_and_nested_option_values() {
        let mut scalars = BTreeMap::new();
        scalars.insert(
            "nuc-01".to_string(),
            OptionEvalResult::Value(json!("nuc-01.vpn.internal")),
        );
        scalars.insert(
            "raspi-01".to_string(),
            OptionEvalResult::Missing {
                attr: "example.com".to_string(),
            },
        );
        let inline = format_option_eval_output(&scalars, true);
        assert!(inline.contains("nuc-01    nuc-01.vpn.internal"));
        assert!(inline.contains("raspi-01  (not set)"));

        let mut nested = BTreeMap::new();
        nested.insert(
            "nuc-01".to_string(),
            OptionEvalResult::Value(json!({
                "api-ready": {
                    "type": "http",
                    "origin": "remote",
                    "target": "http://127.0.0.1:8080/ready",
                    "expectStatus": 200
                }
            })),
        );
        let block = format_option_eval_output(&nested, true);
        assert!(block.contains("nuc-01:\n  {"));
        assert!(block.contains("\"target\": \"http://127.0.0.1:8080/ready\""));
    }
}
