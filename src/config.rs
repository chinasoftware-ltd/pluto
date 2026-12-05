use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use snafu::ResultExt;

use crate::error::{
    BuildError, CanonicalizeSnafu, ConfigError, ParseTomlSnafu, ReadFileSnafu,
};
use crate::ssh::{SshTarget, parse_ssh_uri};

/// Engineer-local settings loaded from `~/.config/pluto/config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct UserConfig {
    pub include: Vec<String>,
    pub eval: EvalConfig,
    pub ssh: SshConfig,
    pub hives: BTreeMap<String, HiveEntry>,
}

/// Evaluation resource limits from user config.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct EvalConfig {
    pub workers: usize,
    pub max_memory_mb: usize,
}

impl Default for EvalConfig {
    fn default() -> Self {
        Self {
            workers: 4,
            max_memory_mb: 2048,
        }
    }
}

/// SSH authentication concurrency preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct SshConfig {
    pub max_concurrent_auth: Option<usize>,
}

/// Hive entry in `[hives]` supporting either a path string or a detailed table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum HiveEntry {
    Path(String),
    Detailed {
        path: Option<String>,
        git: Option<String>,
        #[serde(default)]
        tags: Vec<String>,
    },
}

/// Resolved target hive reference ready for Nix commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiveRef {
    pub name: Option<String>,
    pub flake_ref: String,
}

impl UserConfig {
    /// Loads the default user configuration if present, or returns defaults.
    pub fn load_default() -> Result<Self, ConfigError> {
        let Some(home) = home_dir() else {
            return Ok(Self::default());
        };
        let path = home.join(".config/pluto/config.toml");
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::load_from_path(&path)
    }

    /// Loads configuration from `path`, recursively merging `include` files.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let mut visited = HashSet::new();
        Self::load_recursive(path, &mut visited)
    }

    fn load_recursive(path: &Path, visited: &mut HashSet<PathBuf>) -> Result<Self, ConfigError> {
        let canonical = std::fs::canonicalize(path).context(CanonicalizeSnafu {
            path: path.to_path_buf(),
        })?;
        if !visited.insert(canonical.clone()) {
            return Err(ConfigError::IncludeCycle { path: canonical });
        }

        let contents = std::fs::read_to_string(&canonical).context(ReadFileSnafu {
            path: canonical.clone(),
        })?;
        let raw: RawUserConfig = toml::from_str(&contents).context(ParseTomlSnafu {
            path: canonical.clone(),
        })?;

        let base_dir = canonical.parent().unwrap_or_else(|| Path::new("."));
        let mut merged = Self::default();
        for inc in &raw.include {
            let inc_path = resolve_config_path(inc, base_dir)?;
            let child = Self::load_recursive(&inc_path, visited)?;
            merged.merge_from(child);
        }
        visited.remove(&canonical);

        merged.apply_raw(raw, base_dir)?;
        Ok(merged)
    }

    fn merge_from(&mut self, other: Self) {
        if other.eval != EvalConfig::default() {
            self.eval = other.eval;
        }
        if other.ssh.max_concurrent_auth.is_some() {
            self.ssh.max_concurrent_auth = other.ssh.max_concurrent_auth;
        }
        for (name, entry) in other.hives {
            self.hives.insert(name, entry);
        }
    }

    fn apply_raw(&mut self, raw: RawUserConfig, base_dir: &Path) -> Result<(), ConfigError> {
        if let Some(eval) = raw.eval {
            if let Some(workers) = eval.workers {
                self.eval.workers = workers;
            }
            if let Some(max_memory_mb) = eval.max_memory_mb {
                self.eval.max_memory_mb = max_memory_mb;
            }
        }
        if let Some(ssh) = raw.ssh
            && ssh.max_concurrent_auth.is_some()
        {
            self.ssh.max_concurrent_auth = ssh.max_concurrent_auth;
        }
        for (name, entry) in raw.hives {
            let expanded = expand_hive_entry(entry, base_dir)?;
            self.hives.insert(name, expanded);
        }
        Ok(())
    }

    /// Resolves a `--hive` argument (alias, local path, or flake URI) to a flake reference.
    pub fn resolve_hive(&self, spec: Option<&str>) -> Result<HiveRef, ConfigError> {
        let Some(spec) = spec else {
            return Ok(HiveRef {
                name: None,
                flake_ref: ".".to_string(),
            });
        };

        if let Some(entry) = self.hives.get(spec) {
            let flake_ref = match entry {
                HiveEntry::Path(path) => path.clone(),
                HiveEntry::Detailed { path, git, .. } => path
                    .clone()
                    .or_else(|| git.clone())
                    .ok_or_else(|| ConfigError::UnknownHive {
                        spec: spec.to_string(),
                    })?,
            };
            return Ok(HiveRef {
                name: Some(spec.to_string()),
                flake_ref,
            });
        }

        let expanded = expand_tilde(spec)?;
        if expanded.exists() {
            return Ok(HiveRef {
                name: None,
                flake_ref: expanded.to_string_lossy().into_owned(),
            });
        }

        if looks_like_flake_ref(spec) {
            return Ok(HiveRef {
                name: None,
                flake_ref: spec.to_string(),
            });
        }

        Err(ConfigError::UnknownHive {
            spec: spec.to_string(),
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawUserConfig {
    include: Vec<String>,
    eval: Option<RawEvalConfig>,
    ssh: Option<SshConfig>,
    hives: BTreeMap<String, HiveEntry>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawEvalConfig {
    workers: Option<usize>,
    max_memory_mb: Option<usize>,
}

fn expand_hive_entry(entry: HiveEntry, base_dir: &Path) -> Result<HiveEntry, ConfigError> {
    match entry {
        HiveEntry::Path(p) => Ok(HiveEntry::Path(
            resolve_config_path(&p, base_dir)?.to_string_lossy().into_owned(),
        )),
        HiveEntry::Detailed { path, git, tags } => {
            let resolved_path = path
                .map(|p| resolve_config_path(&p, base_dir).map(|pb| pb.to_string_lossy().into_owned()))
                .transpose()?;
            Ok(HiveEntry::Detailed {
                path: resolved_path,
                git,
                tags,
            })
        }
    }
}

fn resolve_config_path(raw: &str, base_dir: &Path) -> Result<PathBuf, ConfigError> {
    let expanded = expand_tilde(raw)?;
    if expanded.is_absolute() {
        Ok(expanded)
    } else {
        Ok(base_dir.join(expanded))
    }
}

fn expand_tilde(raw: &str) -> Result<PathBuf, ConfigError> {
    if raw == "~" {
        return home_dir().ok_or_else(|| ConfigError::MissingHome {
            raw: raw.to_string(),
        });
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        let home = home_dir().ok_or_else(|| ConfigError::MissingHome {
            raw: raw.to_string(),
        })?;
        return Ok(home.join(rest));
    }
    Ok(PathBuf::from(raw))
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn looks_like_flake_ref(spec: &str) -> bool {
    spec.contains(':') || spec.starts_with('.') || spec.starts_with('/')
}

/// Hive-level metadata exported by `.#deployHive.meta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HiveMeta {
    pub name: String,
    pub builder: Option<BuilderConfig>,
    pub attic: Option<AtticConfig>,
    #[serde(default)]
    pub build_local: Option<bool>,
    #[serde(default)]
    pub audit: AuditHiveConfig,
    pub rollout: RolloutConfig,
}

/// Hive-level security audit thresholds and suppressions from `meta.audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuditHiveConfig {
    pub max_lock_age_days: u64,
    pub max_generation_age_days: u64,
    pub ignore: BTreeMap<String, AuditIgnoreEntry>,
    pub ignore_cves: BTreeMap<String, AuditIgnoreEntry>,
}

impl Default for AuditHiveConfig {
    fn default() -> Self {
        Self {
            max_lock_age_days: 30,
            max_generation_age_days: 30,
            ignore: BTreeMap::new(),
            ignore_cves: BTreeMap::new(),
        }
    }
}

/// Suppression entry with an optional reason and `YYYY-MM-DD` expiry date.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuditIgnoreEntry {
    pub reason: Option<String>,
    pub expires: Option<String>,
}

/// Per-host audit suppression settings from `deployment.audit`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NodeAuditConfig {
    pub ignore: Vec<String>,
}

/// Detailed builder target with optional jump host and SSH flags.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DetailedBuilderSpec {
    pub uri: String,
    #[serde(default)]
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub ssh_opts: Vec<String>,
}

/// Single builder target specification supporting a plain URI or SSH options.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BuilderSpec {
    Uri(String),
    Detailed(DetailedBuilderSpec),
}

impl BuilderSpec {
    /// Returns the builder SSH URI string.
    pub fn uri(&self) -> &str {
        match self {
            Self::Uri(uri) => uri.as_str(),
            Self::Detailed(d) => d.uri.as_str(),
        }
    }

    /// Returns the optional proxy jump host configured for this builder.
    pub fn proxy_jump(&self) -> Option<&str> {
        match self {
            Self::Uri(_) => None,
            Self::Detailed(d) => d.proxy_jump.as_deref(),
        }
    }

    /// Returns extra SSH options configured for this builder.
    pub fn ssh_opts(&self) -> &[String] {
        match self {
            Self::Uri(_) => &[],
            Self::Detailed(d) => d.ssh_opts.as_slice(),
        }
    }

    /// Converts this builder spec into a full `SshTarget`.
    pub fn to_ssh_target(&self) -> Result<SshTarget, BuildError> {
        let mut target = parse_ssh_uri(self.uri())?;
        target.proxy_jump = self.proxy_jump().map(ToOwned::to_owned);
        target.ssh_opts = self.ssh_opts().to_vec();
        Ok(target)
    }
}

/// Remote builder specification supporting a single spec or per-system specs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BuilderConfig {
    Single(BuilderSpec),
    BySystem(BTreeMap<String, BuilderSpec>),
}

impl BuilderConfig {
    /// Returns the builder spec for `system`, falling back to `"default"` if mapped.
    pub fn for_system(&self, system: &str) -> Option<&BuilderSpec> {
        match self {
            Self::Single(spec) => Some(spec),
            Self::BySystem(map) => map.get(system).or_else(|| map.get("default")),
        }
    }
}

/// Binary cache endpoint and public key configured for the hive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AtticConfig {
    pub endpoint: String,
    pub cache: String,
    #[serde(default)]
    pub public_key: Option<String>,
}

/// Default wave concurrency, canary count, and failure limit for the hive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RolloutConfig {
    pub concurrency: usize,
    #[serde(default = "default_canary")]
    pub canary: usize,
    #[serde(default = "default_max_failures")]
    pub max_failures: Option<usize>,
}

fn default_canary() -> usize {
    1
}

fn default_max_failures() -> Option<usize> {
    Some(0)
}

/// Per-host deployment metadata evaluated from `.#deployHive.nodeMeta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeMeta {
    #[serde(default = "default_true")]
    pub enable: bool,
    pub host: String,
    pub user: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub ssh_opts: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub wave: i32,
    #[serde(default)]
    pub build_local: Option<bool>,
    #[serde(default)]
    pub build_on_target: bool,
    pub system: String,
    #[serde(default)]
    pub nixos_release: Option<String>,
    pub attic: Option<NodeAtticConfig>,
    pub magic_rollback: MagicRollbackConfig,
    #[serde(default)]
    pub watch_units: Vec<String>,
    #[serde(default)]
    pub checks: BTreeMap<String, CheckConfig>,
    #[serde(default)]
    pub audit: NodeAuditConfig,
}

fn default_true() -> bool {
    true
}

/// Per-host Attic substituter settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeAtticConfig {
    pub substituter: Option<String>,
    pub public_key: Option<String>,
}

/// Per-host magic rollback configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MagicRollbackConfig {
    pub enable: bool,
    pub activate_timeout_secs: u64,
    pub soak_secs: u64,
}

/// Health check declared under `deployment.checks.<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckConfig {
    #[serde(rename = "type")]
    pub kind: CheckKind,
    pub origin: CheckOrigin,
    pub target: String,
    pub expect_status: u16,
    pub timeout_secs: u64,
    pub retries: u32,
}

/// Supported health check types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckKind {
    Http,
    Tcp,
    Systemd,
    Command,
}

/// Execution origin for a health check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckOrigin {
    Local,
    Remote,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn loads_user_config_with_includes_and_override_precedence() {
        let dir = TempDir::new().unwrap();
        let team_path = dir.path().join("team.toml");
        let main_path = dir.path().join("config.toml");

        std::fs::write(
            &team_path,
            r#"
[eval]
workers = 2
max_memory_mb = 1024

[hives]
office = "./hives/office"
prod = { git = "git+ssh://git@example.com/org/prod.git", tags = ["prod"] }
"#,
        )
        .unwrap();

        std::fs::write(
            &main_path,
            format!(
                r#"
include = ["{}"]

[eval]
workers = 8

[ssh]
max_concurrent_auth = 1

[hives]
office = "/opt/hives/office-local"
"#,
                team_path.display()
            ),
        )
        .unwrap();

        let cfg = UserConfig::load_from_path(&main_path).unwrap();
        assert_eq!(cfg.eval.workers, 8);
        assert_eq!(cfg.eval.max_memory_mb, 1024);
        assert_eq!(cfg.ssh.max_concurrent_auth, Some(1));
        assert_eq!(
            cfg.resolve_hive(Some("office")).unwrap(),
            HiveRef {
                name: Some("office".to_string()),
                flake_ref: "/opt/hives/office-local".to_string(),
            }
        );
        assert_eq!(
            cfg.resolve_hive(Some("prod")).unwrap(),
            HiveRef {
                name: Some("prod".to_string()),
                flake_ref: "git+ssh://git@example.com/org/prod.git".to_string(),
            }
        );
    }

    #[test]
    fn detects_config_include_cycles() {
        let dir = TempDir::new().unwrap();
        let a_path = dir.path().join("a.toml");
        let b_path = dir.path().join("b.toml");

        std::fs::write(&a_path, format!("include = [\"{}\"]\n", b_path.display())).unwrap();
        std::fs::write(&b_path, format!("include = [\"{}\"]\n", a_path.display())).unwrap();

        let err = UserConfig::load_from_path(&a_path).unwrap_err();
        assert!(matches!(err, ConfigError::IncludeCycle { .. }));
    }

    #[test]
    fn resolves_local_directory_and_unknown_hive() {
        let dir = TempDir::new().unwrap();
        let cfg = UserConfig::default();

        let resolved = cfg
            .resolve_hive(Some(dir.path().to_str().unwrap()))
            .unwrap();
        assert_eq!(resolved.name, None);
        assert_eq!(resolved.flake_ref, dir.path().to_str().unwrap());

        let err = cfg.resolve_hive(Some("missing-alias")).unwrap_err();
        assert!(matches!(err, ConfigError::UnknownHive { .. }));
    }

    #[test]
    fn deserializes_single_and_per_system_hive_meta() {
        let single: HiveMeta = serde_json::from_str(
            r#"{
                "name": "single",
                "builder": "ssh://builder.vpn.internal",
                "attic": null,
                "rollout": { "concurrency": 16, "canary": 1, "maxFailures": 0 }
            }"#,
        )
        .unwrap();
        assert_eq!(single.rollout.canary, 1);
        assert_eq!(single.rollout.max_failures, Some(0));
        assert_eq!(
            single
                .builder
                .as_ref()
                .and_then(|b| b.for_system("x86_64-linux"))
                .map(BuilderSpec::uri),
            Some("ssh://builder.vpn.internal")
        );

        let per_sys: HiveMeta = serde_json::from_str(
            r#"{
                "name": "multi",
                "builder": {
                    "x86_64-linux": "ssh://x86.internal",
                    "default": "ssh://fallback.internal"
                },
                "attic": {
                    "endpoint": "https://attic.internal",
                    "cache": "fleet",
                    "publicKey": "fleet:123"
                },
                "rollout": { "concurrency": 8, "canary": 1, "maxFailures": null }
            }"#,
        )
        .unwrap();
        assert_eq!(per_sys.rollout.max_failures, None);
        let builder = per_sys.builder.as_ref().unwrap();
        assert_eq!(
            builder.for_system("x86_64-linux").map(BuilderSpec::uri),
            Some("ssh://x86.internal")
        );
        assert_eq!(
            builder.for_system("aarch64-linux").map(BuilderSpec::uri),
            Some("ssh://fallback.internal")
        );

        let detailed: HiveMeta = serde_json::from_str(
            r#"{
                "name": "detailed",
                "builder": {
                    "uri": "ssh://root@10.100.0.240",
                    "proxyJump": "root@jump.example.com",
                    "sshOpts": ["-o", "StrictHostKeyChecking=accept-new"]
                },
                "attic": null,
                "rollout": { "concurrency": 4, "canary": 0, "maxFailures": 2 }
            }"#,
        )
        .unwrap();
        assert_eq!(detailed.rollout.canary, 0);
        assert_eq!(detailed.rollout.max_failures, Some(2));
        let spec = detailed
            .builder
            .as_ref()
            .and_then(|b| b.for_system("x86_64-linux"))
            .unwrap();
        let target = spec.to_ssh_target().unwrap();
        assert_eq!(target.proxy_jump.as_deref(), Some("root@jump.example.com"));
        assert_eq!(target.ssh_opts, vec!["-o", "StrictHostKeyChecking=accept-new"]);

        let detailed_by_sys: HiveMeta = serde_json::from_str(
            r#"{
                "name": "detailed-sys",
                "builder": {
                    "x86_64-linux": {
                        "uri": "ssh://root@10.100.0.240",
                        "proxyJump": "root@jump.example.com"
                    }
                },
                "attic": null,
                "rollout": { "concurrency": 4 }
            }"#,
        )
        .unwrap();
        assert_eq!(detailed_by_sys.rollout.canary, 1);
        assert_eq!(detailed_by_sys.rollout.max_failures, Some(0));
        let sys_spec = detailed_by_sys
            .builder
            .as_ref()
            .and_then(|b| b.for_system("x86_64-linux"))
            .unwrap();
        assert_eq!(sys_spec.proxy_jump(), Some("root@jump.example.com"));
    }

    #[test]
    fn deserializes_node_meta_with_null_user_and_checks() {
        let node: NodeMeta = serde_json::from_str(
            r#"{
                "enable": true,
                "host": "nuc-01.vpn.internal",
                "user": null,
                "port": null,
                "tags": ["canary", "nuc"],
                "wave": 0,
                "buildOnTarget": false,
                "system": "x86_64-linux",
                "nixosRelease": "25.11",
                "attic": { "substituter": "https://attic.internal/fleet", "publicKey": null },
                "magicRollback": { "enable": true, "activateTimeoutSecs": 120, "soakSecs": 10 },
                "watchUnits": ["my-api.service"],
                "checks": {
                    "api-ready": {
                        "type": "http",
                        "origin": "remote",
                        "target": "http://127.0.0.1:8080/ready",
                        "expectStatus": 200,
                        "timeoutSecs": 10,
                        "retries": 3
                    }
                }
            }"#,
        )
        .unwrap();

        assert_eq!(node.user, None);
        assert_eq!(node.port, None);
        assert_eq!(node.wave, 0);
        assert_eq!(node.nixos_release.as_deref(), Some("25.11"));
        assert_eq!(node.checks["api-ready"].kind, CheckKind::Http);
        assert_eq!(node.checks["api-ready"].origin, CheckOrigin::Remote);

        assert!(
            serde_json::from_str::<MagicRollbackConfig>(
                r#"{ "enable": true, "activateTimeoutSecs": 120, "confirmTimeoutSecs": 60, "soakSecs": 10 }"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<MagicRollbackConfig>(r#"{ "enable": true, "soakSecs": 10 }"#)
                .is_err()
        );
    }
}
