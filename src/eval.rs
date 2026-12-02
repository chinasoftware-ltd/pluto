use std::collections::BTreeMap;
use std::process::Stdio;

use serde::{Deserialize, Serialize};
use snafu::ResultExt;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::cli::TargetArgs;
use crate::config::{HiveMeta, NodeMeta};
use crate::error::{EvalError, ParseJsonSnafu, SpawnSnafu};
use crate::events::{EventSender, HostPhase, PlutoEvent};
use crate::selector::HostSelector;

/// Options controlling `nix-eval-jobs` execution.
#[derive(Debug, Clone)]
pub struct EvalOptions {
    pub flake_ref: String,
    pub workers: usize,
    pub max_memory_mb: usize,
    pub selected_hosts: Vec<String>,
}

/// Aggregated evaluation result for selected hosts.
#[derive(Debug, Clone, Default)]
pub struct EvalReport {
    pub jobs: BTreeMap<String, EvaluatedHost>,
    pub errors: BTreeMap<String, String>,
}

/// Successfully evaluated NixOS system derivation for a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvaluatedHost {
    pub host: String,
    pub drv_path: String,
    pub out_path: String,
    pub system: String,
}

/// Single parsed line emitted by `nix-eval-jobs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedJob {
    Ok(EvaluatedHost),
    Err { host: String, error: String },
}

/// Result of evaluating a NixOS option path on one host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OptionEvalResult {
    Value(serde_json::Value),
    Missing { attr: String },
}

#[derive(Debug, Deserialize)]
struct RawOptionResult {
    ok: bool,
    #[serde(default)]
    value: serde_json::Value,
    missing: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEvalLine {
    #[serde(default)]
    attr: String,
    drv_path: Option<String>,
    #[serde(default)]
    outputs: BTreeMap<String, String>,
    system: Option<String>,
    error: Option<String>,
}

/// Builds a `--select` Nix expression filtering `.#deployHive.jobs` to `hosts`.
pub fn build_select_expr(hosts: &[String]) -> Result<String, EvalError> {
    let mut entries = Vec::with_capacity(hosts.len());
    for host in hosts {
        let quoted = serde_json::to_string(host).map_err(|source| EvalError::ParseJson {
            context: "host name serialization".to_string(),
            source,
        })?;
        entries.push(format!("{quoted} = null;"));
    }
    Ok(format!(
        "jobs: builtins.intersectAttrs {{ {} }} jobs",
        entries.join(" ")
    ))
}

/// Parses a dotted NixOS option path with optional double-quoted attribute segments.
pub fn parse_option_path(raw: &str) -> Result<Vec<String>, EvalError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EvalError::InvalidOptionPath {
            path: raw.to_string(),
            detail: "path cannot be empty".to_string(),
        });
    }

    let mut segments = Vec::new();
    let mut chars = trimmed.chars().peekable();
    while let Some(&ch) = chars.peek() {
        let seg = if ch == '"' {
            parse_quoted_segment(&mut chars, raw)?
        } else {
            parse_bare_segment(&mut chars, raw)?
        };
        if seg.is_empty() {
            return Err(EvalError::InvalidOptionPath {
                path: raw.to_string(),
                detail: "empty attribute segment".to_string(),
            });
        }
        segments.push(seg);

        match chars.next() {
            None => break,
            Some('.') if chars.peek().is_some() => continue,
            Some('.') => {
                return Err(EvalError::InvalidOptionPath {
                    path: raw.to_string(),
                    detail: "trailing dot".to_string(),
                });
            }
            Some(other) => {
                return Err(EvalError::InvalidOptionPath {
                    path: raw.to_string(),
                    detail: format!("unexpected character '{other}'"),
                });
            }
        }
    }

    if segments.len() > 1 && segments[0] == "config" {
        segments.remove(0);
    }

    Ok(segments)
}

fn parse_quoted_segment(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    raw: &str,
) -> Result<String, EvalError> {
    chars.next();
    let mut seg = String::new();
    let mut escaped = false;
    for ch in chars.by_ref() {
        if escaped {
            seg.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Ok(seg);
        } else {
            seg.push(ch);
        }
    }
    Err(EvalError::InvalidOptionPath {
        path: raw.to_string(),
        detail: "unterminated quote".to_string(),
    })
}

fn parse_bare_segment(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    raw: &str,
) -> Result<String, EvalError> {
    let mut seg = String::new();
    while let Some(&ch) = chars.peek() {
        if ch == '.' {
            break;
        }
        if ch == '"' || ch.is_whitespace() {
            return Err(EvalError::InvalidOptionPath {
                path: raw.to_string(),
                detail: format!("unexpected character '{ch}' in unquoted segment"),
            });
        }
        seg.push(ch);
        chars.next();
    }
    Ok(seg)
}

/// Builds a `--apply` Nix expression evaluating `path` under `cfg.config` for `hosts`.
pub fn build_option_eval_expr(hosts: &[String], path: &[String]) -> Result<String, EvalError> {
    let mut host_entries = Vec::with_capacity(hosts.len());
    for host in hosts {
        let quoted = serde_json::to_string(host).map_err(|source| EvalError::ParseJson {
            context: "host name serialization".to_string(),
            source,
        })?;
        host_entries.push(format!("{quoted} = null;"));
    }

    let mut path_entries = Vec::with_capacity(path.len());
    for segment in path {
        let quoted = serde_json::to_string(segment).map_err(|source| EvalError::ParseJson {
            context: "option path serialization".to_string(),
            source,
        })?;
        path_entries.push(quoted);
    }

    Ok(format!(
        "cfgs: let selected = builtins.intersectAttrs {{ {} }} cfgs; \
         path = [ {} ]; \
         lookup = p: v: \
           if p == [ ] then {{ ok = true; value = v; }} \
           else if builtins.isAttrs v && builtins.hasAttr (builtins.head p) v then \
             lookup (builtins.tail p) (builtins.getAttr (builtins.head p) v) \
           else {{ ok = false; missing = builtins.head p; }}; \
         in builtins.mapAttrs (_: cfg: lookup path cfg.config) selected",
        host_entries.join(" "),
        path_entries.join(" ")
    ))
}

/// Parses one JSONL line from `nix-eval-jobs`.
pub fn parse_eval_job_line(line: &str) -> Result<ParsedJob, EvalError> {
    let raw: RawEvalLine = serde_json::from_str(line).context(ParseJsonSnafu {
        context: "nix-eval-jobs output".to_string(),
    })?;

    let host = raw.attr.trim();
    if host.is_empty() {
        return Err(EvalError::MissingHostName);
    }
    let host = host.to_string();

    if let Some(error) = raw.error {
        return Ok(ParsedJob::Err {
            host,
            error: enrich_eval_error(error),
        });
    }

    let out_path = raw
        .outputs
        .get("out")
        .cloned()
        .ok_or_else(|| EvalError::MissingOutOutput { attr: host.clone() })?;
    let drv_path = raw
        .drv_path
        .ok_or_else(|| EvalError::MissingOutOutput { attr: host.clone() })?;
    let system = raw.system.unwrap_or_default();

    Ok(ParsedJob::Ok(EvaluatedHost {
        host,
        drv_path,
        out_path,
        system,
    }))
}

/// Evaluates hive metadata, node metadata, and host derivations via Nix CLI tools.
#[derive(Debug, Clone, Default)]
pub struct NixEvaluator {
    pub extra_nix_args: Vec<String>,
}

impl NixEvaluator {
    /// Creates an evaluator with default Nix CLI arguments.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an evaluator configured from global CLI flags (including `-v` / `--show-trace`).
    pub fn from_target(target: &TargetArgs) -> Self {
        let mut extra_nix_args = Vec::new();
        if target.show_trace || target.verbose > 0 {
            extra_nix_args.push("--show-trace".to_string());
        }
        Self { extra_nix_args }
    }

    /// Evaluates `.#deployHive.meta` as JSON.
    pub async fn load_hive_meta(&self, flake_ref: &str) -> Result<HiveMeta, EvalError> {
        let attr = format!("{flake_ref}#deployHive.meta");
        let stdout = self.run_nix_eval(&attr).await?;
        serde_json::from_str(&stdout).context(ParseJsonSnafu { context: attr })
    }

    /// Evaluates `.#deployHive.nodeMeta` as JSON without instantiating system derivations.
    pub async fn load_node_meta(
        &self,
        flake_ref: &str,
    ) -> Result<BTreeMap<String, NodeMeta>, EvalError> {
        let attr = format!("{flake_ref}#deployHive.nodeMeta");
        let stdout = self.run_nix_eval(&attr).await?;
        serde_json::from_str(&stdout).context(ParseJsonSnafu { context: attr })
    }

    /// Evaluates `.#deployHive.nodeMeta` for matching hosts, returning `(total_hosts, evaluated)`.
    pub async fn load_node_meta_for_selector(
        &self,
        flake_ref: &str,
        selector: &HostSelector,
    ) -> Result<(usize, BTreeMap<String, NodeMeta>), EvalError> {
        if !selector.can_prefilter_by_name() {
            let meta = self.load_node_meta(flake_ref).await?;
            return Ok((meta.len(), meta));
        }

        let attr = format!("{flake_ref}#deployHive.nodeMeta");
        let names_stdout = self
            .run_nix_eval_with_apply(&attr, Some("builtins.attrNames"))
            .await?;
        let all_names: Vec<String> =
            serde_json::from_str(&names_stdout).context(ParseJsonSnafu {
                context: format!("{attr} (attrNames)"),
            })?;
        let total = all_names.len();
        let candidates: Vec<String> = all_names
            .into_iter()
            .filter(|name| selector.matches_name_prefilter(name))
            .collect();

        if candidates.is_empty() {
            return Ok((total, BTreeMap::new()));
        }
        if candidates.len() == total {
            let meta = self.load_node_meta(flake_ref).await?;
            return Ok((total, meta));
        }

        let select_expr = build_select_expr(&candidates)?;
        let stdout = self
            .run_nix_eval_with_apply(&attr, Some(&select_expr))
            .await?;
        let meta = serde_json::from_str(&stdout).context(ParseJsonSnafu { context: attr })?;
        Ok((total, meta))
    }

    /// Evaluates a single NixOS option path on `hosts` under `.#deployHive.nixosConfigurations`.
    pub async fn evaluate_option(
        &self,
        flake_ref: &str,
        hosts: &[String],
        option: &str,
    ) -> Result<BTreeMap<String, OptionEvalResult>, EvalError> {
        let path = parse_option_path(option)?;
        if hosts.is_empty() {
            return Ok(BTreeMap::new());
        }

        let attr = format!("{flake_ref}#deployHive.nixosConfigurations");
        let apply_expr = build_option_eval_expr(hosts, &path)?;
        let stdout = self
            .run_nix_eval_with_apply(&attr, Some(&apply_expr))
            .await?;
        let raw: BTreeMap<String, RawOptionResult> =
            serde_json::from_str(&stdout).context(ParseJsonSnafu {
                context: format!("{attr} ({option})"),
            })?;

        Ok(raw
            .into_iter()
            .map(|(host, res)| {
                let mapped = if res.ok {
                    OptionEvalResult::Value(res.value)
                } else {
                    OptionEvalResult::Missing {
                        attr: res.missing.unwrap_or_default(),
                    }
                };
                (host, mapped)
            })
            .collect())
    }

    /// Evaluates selected host system derivations in a single `nix-eval-jobs` pass.
    pub async fn evaluate_jobs(&self, opts: &EvalOptions) -> Result<EvalReport, EvalError> {
        self.evaluate_jobs_with_events(opts, None).await
    }

    /// Evaluates selected host derivations, emitting `Evaluated`/`Failed` events as each host finishes.
    pub async fn evaluate_jobs_streaming(
        &self,
        opts: &EvalOptions,
        events: &EventSender,
    ) -> Result<EvalReport, EvalError> {
        self.evaluate_jobs_with_events(opts, Some(events)).await
    }

    async fn evaluate_jobs_with_events(
        &self,
        opts: &EvalOptions,
        events: Option<&EventSender>,
    ) -> Result<EvalReport, EvalError> {
        let flake_target = format!("{}#deployHive.jobs", opts.flake_ref);
        let mut cmd = Command::new("nix-eval-jobs");
        cmd.arg("--workers")
            .arg(opts.workers.max(1).to_string())
            .arg("--max-memory-size")
            .arg(opts.max_memory_mb.max(128).to_string());

        if !opts.selected_hosts.is_empty() {
            let expr = build_select_expr(&opts.selected_hosts)?;
            cmd.arg("--select").arg(expr);
        }

        cmd.args(&self.extra_nix_args)
            .arg("--flake")
            .arg(&flake_target)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().context(SpawnSnafu {
            program: "nix-eval-jobs".to_string(),
        })?;

        let stdout = child.stdout.take().expect("stdout piped");
        let stderr = child.stderr.take().expect("stderr piped");

        let stderr_handle = tokio::spawn(async move {
            let mut reader = BufReader::new(stderr).lines();
            let mut lines = Vec::new();
            while let Ok(Some(line)) = reader.next_line().await {
                lines.push(line);
            }
            lines.join("\n")
        });

        let mut report = EvalReport::default();
        let mut lines = BufReader::new(stdout).lines();
        while let Some(line) = lines.next_line().await.map_err(|source| EvalError::Spawn {
            program: "nix-eval-jobs".to_string(),
            source,
        })? {
            if line.trim().is_empty() {
                continue;
            }
            match parse_eval_job_line(&line)? {
                ParsedJob::Ok(host_job) => {
                    if let Some(ev) = events {
                        ev.emit(PlutoEvent::HostPhase {
                            host: host_job.host.clone(),
                            phase: HostPhase::Evaluated,
                            detail: Some(host_job.out_path.clone()),
                        });
                    }
                    report.jobs.insert(host_job.host.clone(), host_job);
                }
                ParsedJob::Err { host, error } => {
                    if let Some(ev) = events {
                        ev.emit(PlutoEvent::HostPhase {
                            host: host.clone(),
                            phase: HostPhase::Failed,
                            detail: Some(error.clone()),
                        });
                    }
                    report.errors.insert(host, error);
                }
            }
        }

        let status = child.wait().await.context(SpawnSnafu {
            program: "nix-eval-jobs".to_string(),
        })?;
        let stderr_text = stderr_handle.await.unwrap_or_default();

        if !status.success() && report.errors.is_empty() {
            return Err(EvalError::CommandFailed {
                program: "nix-eval-jobs".to_string(),
                code: status.code().unwrap_or(1),
                stderr: enrich_eval_error(stderr_text.trim().to_string()),
            });
        }

        Ok(report)
    }

    /// Evaluates a flake attribute with a Nix `--apply` transform and returns raw JSON stdout.
    pub async fn eval_apply(&self, attr: &str, apply_expr: &str) -> Result<String, EvalError> {
        self.run_nix_eval_with_apply(attr, Some(apply_expr)).await
    }

    async fn run_nix_eval(&self, attr: &str) -> Result<String, EvalError> {
        self.run_nix_eval_with_apply(attr, None).await
    }

    async fn run_nix_eval_with_apply(
        &self,
        attr: &str,
        apply_expr: Option<&str>,
    ) -> Result<String, EvalError> {
        let mut cmd = Command::new("nix");
        cmd.arg("eval").arg("--json");
        if let Some(expr) = apply_expr {
            cmd.arg("--apply").arg(expr);
        }
        cmd.args(&self.extra_nix_args).arg(attr);
        let output = cmd.output().await.context(SpawnSnafu {
            program: "nix".to_string(),
        })?;

        if !output.status.success() {
            let stderr = enrich_eval_error(String::from_utf8_lossy(&output.stderr).trim().to_string());
            return Err(EvalError::CommandFailed {
                program: "nix eval".to_string(),
                code: output.status.code().unwrap_or(1),
                stderr,
            });
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn enrich_eval_error(mut msg: String) -> String {
    let hints = [
        (
            msg.contains("does not provide attribute") && msg.contains("deployHive"),
            "export 'deployHive = pluto.lib.mkHive ...;' in your flake.nix",
        ),
        (
            msg.contains("nix.registry.nixpkgs.to") && msg.contains("conflicting definition"),
            "Building with an uninstantiated nixpkgs as input sets nix.registry.nixpkgs.to by default. If your config manages it too, set nixpkgs.flake.setFlakeRegistry = false and nixpkgs.flake.setNixPath = false (or pass an instantiated pkgs to meta.nixpkgs).",
        ),
    ];
    for (matched, hint) in hints {
        if matched {
            if !msg.is_empty() && !msg.ends_with('\n') {
                msg.push('\n');
            }
            msg.push_str("hint: ");
            msg.push_str(hint);
        }
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enables_show_trace_from_verbose_or_explicit_flag() {
        let default_eval = NixEvaluator::from_target(&TargetArgs::default());
        assert!(default_eval.extra_nix_args.is_empty());

        let verbose_target = TargetArgs {
            verbose: 1,
            ..TargetArgs::default()
        };
        assert_eq!(
            NixEvaluator::from_target(&verbose_target).extra_nix_args,
            vec!["--show-trace"]
        );

        let trace_target = TargetArgs {
            show_trace: true,
            ..TargetArgs::default()
        };
        assert_eq!(
            NixEvaluator::from_target(&trace_target).extra_nix_args,
            vec!["--show-trace"]
        );
    }

    #[test]
    fn parses_real_eval_job_line_with_null_meta() {
        let line = r#"{"attr":"nuc-01","attrPath":["nuc-01"],"constituents":[],"drvPath":"/nix/store/abc-nixos-system-nuc-01.drv","globConstituents":false,"meta":null,"name":"nixos-system-nuc-01","namedConstituents":[],"outputs":{"out":"/nix/store/xyz-nixos-system-nuc-01"},"requiredSystemFeatures":[],"stats":{"allocBytes":123,"wallMs":45},"storeDir":"/nix/store","system":"x86_64-linux"}"#;

        let parsed = parse_eval_job_line(line).unwrap();
        assert_eq!(
            parsed,
            ParsedJob::Ok(EvaluatedHost {
                host: "nuc-01".to_string(),
                drv_path: "/nix/store/abc-nixos-system-nuc-01.drv".to_string(),
                out_path: "/nix/store/xyz-nixos-system-nuc-01".to_string(),
                system: "x86_64-linux".to_string(),
            })
        );
    }

    #[test]
    fn parses_eval_error_line() {
        let line = r#"{"attr":"broken-01","error":"attribute 'foo' missing"}"#;
        let parsed = parse_eval_job_line(line).unwrap();
        assert_eq!(
            parsed,
            ParsedJob::Err {
                host: "broken-01".to_string(),
                error: "attribute 'foo' missing".to_string(),
            }
        );
    }

    #[test]
    fn adds_hint_on_nix_registry_nixpkgs_conflict() {
        let line = r#"{"attr":"host-01","error":"The option `nix.registry.nixpkgs.to.path' has conflicting definition values:"}"#;
        let parsed = parse_eval_job_line(line).unwrap();
        match parsed {
            ParsedJob::Err { host, error } => {
                assert_eq!(host, "host-01");
                assert!(error.contains("Building with an uninstantiated nixpkgs as input"));
                assert!(error.contains("nixpkgs.flake.setFlakeRegistry = false"));
                assert!(error.contains("nixpkgs.flake.setNixPath = false"));
            }
            ParsedJob::Ok(_) => panic!("expected eval error"),
        }
    }

    #[test]
    fn rejects_missing_host_missing_out_and_malformed_json() {
        let missing_host =
            r#"{"attr":"","drvPath":"/nix/store/a.drv","outputs":{"out":"/nix/store/x"}}"#;
        assert!(matches!(
            parse_eval_job_line(missing_host),
            Err(EvalError::MissingHostName)
        ));

        let missing_out = r#"{"attr":"nuc-01","drvPath":"/nix/store/a.drv","outputs":{}}"#;
        assert!(matches!(
            parse_eval_job_line(missing_out),
            Err(EvalError::MissingOutOutput { .. })
        ));

        assert!(matches!(
            parse_eval_job_line("not json"),
            Err(EvalError::ParseJson { .. })
        ));
    }

    #[test]
    fn builds_safe_select_expression() {
        let expr = build_select_expr(&["nuc-01".to_string(), "raspi-01".to_string()]).unwrap();
        assert_eq!(
            expr,
            r#"jobs: builtins.intersectAttrs { "nuc-01" = null; "raspi-01" = null; } jobs"#
        );
    }

    #[test]
    fn parses_option_paths_with_quotes_and_optional_config_prefix() {
        assert_eq!(
            parse_option_path("networking.hostName").unwrap(),
            vec!["networking", "hostName"]
        );
        assert_eq!(
            parse_option_path("config.networking.hostName").unwrap(),
            vec!["networking", "hostName"]
        );
        assert_eq!(
            parse_option_path(r#"services.nginx.virtualHosts."example.com".forceSSL"#).unwrap(),
            vec!["services", "nginx", "virtualHosts", "example.com", "forceSSL"]
        );
        assert_eq!(
            parse_option_path(r#"environment.etc."nix/nix.conf".text"#).unwrap(),
            vec!["environment", "etc", "nix/nix.conf", "text"]
        );

        assert!(parse_option_path("").is_err());
        assert!(parse_option_path(".networking").is_err());
        assert!(parse_option_path("networking.").is_err());
        assert!(parse_option_path("networking..hostName").is_err());
        assert!(parse_option_path(r#"services."unterminated"#).is_err());
    }

    #[test]
    fn builds_safe_option_eval_expression() {
        let expr = build_option_eval_expr(
            &["nuc-01".to_string()],
            &["networking".to_string(), "hostName".to_string()],
        )
        .unwrap();
        assert!(expr.contains(r#"builtins.intersectAttrs { "nuc-01" = null; } cfgs"#));
        assert!(expr.contains(r#"path = [ "networking" "hostName" ]"#));
        assert!(expr.contains("lookup path cfg.config"));
    }
}
