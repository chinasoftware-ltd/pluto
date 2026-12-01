use std::collections::BTreeMap;
use std::process::Stdio;

use serde::{Deserialize, Serialize};
use snafu::ResultExt;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::config::{HiveMeta, NodeMeta};
use crate::error::{EvalError, ParseJsonSnafu, SpawnSnafu};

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
        return Ok(ParsedJob::Err { host, error });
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

    /// Evaluates selected host system derivations in a single `nix-eval-jobs` pass.
    pub async fn evaluate_jobs(&self, opts: &EvalOptions) -> Result<EvalReport, EvalError> {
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
                    report.jobs.insert(host_job.host.clone(), host_job);
                }
                ParsedJob::Err { host, error } => {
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
                stderr: stderr_text.trim().to_string(),
            });
        }

        Ok(report)
    }

    async fn run_nix_eval(&self, attr: &str) -> Result<String, EvalError> {
        let mut cmd = Command::new("nix");
        cmd.arg("eval")
            .arg("--json")
            .args(&self.extra_nix_args)
            .arg(attr);
        let output = cmd.output().await.context(SpawnSnafu {
            program: "nix".to_string(),
        })?;

        if !output.status.success() {
            return Err(EvalError::CommandFailed {
                program: "nix eval".to_string(),
                code: output.status.code().unwrap_or(1),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
