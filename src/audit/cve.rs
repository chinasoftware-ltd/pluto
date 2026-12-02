use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use snafu::ResultExt;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::audit::drv::{DrvWalker, ParsedDrv};
use crate::audit::{AuditFinding, AuditReport, FindingCategory, Severity, SuppressionPolicy};
use crate::config::NodeMeta;
use crate::error::AuditError;
use crate::error::audit::{ParseJsonSnafu, SpawnSnafu, WriteSbomSnafu};
use crate::eval::EvaluatedHost;
use crate::ops::diff::split_store_name;
use crate::ssh::{SshClient, SshExecOpts, SshMode, SshTarget};

/// Unique `(name, version)` package identifier mapped across the audited fleet.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageKey {
    pub name: String,
    pub version: String,
}

/// Packaging ecosystem inferred from Nix package naming conventions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageEcosystem {
    System,
    Python,
    Perl,
    Ruby,
    Rust,
}

/// Host reference pairing raw node key, display label, and CPU architecture.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostRef {
    pub hive_index: usize,
    pub host_key: String,
    pub display: String,
    pub arch: String,
}

impl HostRef {
    /// Builds a `HostRef` from hive metadata, node key, and Nix `system` triple.
    pub fn new(hive_index: usize, hive_prefix: Option<&str>, host_key: &str, system: &str) -> Self {
        let display = match hive_prefix {
            Some(prefix) => format!("{prefix}/{host_key}"),
            None => host_key.to_string(),
        };
        Self {
            hive_index,
            host_key: host_key.to_string(),
            display,
            arch: arch_from_system(system).to_string(),
        }
    }
}

/// Extracts the CPU architecture prefix from a Nix system string such as `x86_64-linux`.
pub fn arch_from_system(system: &str) -> &str {
    system.split('-').next().unwrap_or(system)
}

/// Deduplicated fleet package inventory with host attribution and nixpkgs CVE patches.
#[derive(Debug, Clone, Default)]
pub struct FleetInventory {
    pub packages: BTreeMap<PackageKey, PackageRecord>,
}

/// Hosts containing a package, inferred ecosystems, and patched CVE IDs from nixpkgs.
#[derive(Debug, Clone, Default)]
pub struct PackageRecord {
    pub hosts: BTreeSet<HostRef>,
    pub ecosystems: BTreeSet<PackageEcosystem>,
    pub patched_cves: BTreeSet<String>,
}

impl FleetInventory {
    /// Adds a package observation for `host` along with ecosystem and backported CVE patches.
    pub fn record(
        &mut self,
        key: PackageKey,
        ecosystem: PackageEcosystem,
        host: HostRef,
        patched_cves: BTreeSet<String>,
    ) {
        if !is_scannable_package(&key.name, &key.version) {
            return;
        }
        let entry = self.packages.entry(key).or_default();
        entry.hosts.insert(host);
        entry.ecosystems.insert(ecosystem);
        entry.patched_cves.extend(patched_cves);
    }

    /// Merges known nixpkgs `CVE-*.patch` backports for matching `(name, version)` keys.
    pub fn apply_patch_index(&mut self, patch_index: &BTreeMap<PackageKey, BTreeSet<String>>) {
        for (key, record) in &mut self.packages {
            if let Some(patches) = patch_index.get(key) {
                record.patched_cves.extend(patches.iter().cloned());
            }
        }
    }
}

/// Parameters for collecting offline package inventories and nixpkgs CVE patches.
pub struct DrvInventoryParams<'a> {
    pub hive_index: usize,
    pub hive_prefix: Option<&'a str>,
    pub jobs: &'a BTreeMap<String, EvaluatedHost>,
    pub populate_packages: bool,
}

/// Result of offline `.drv` / local closure collection for one hive.
#[derive(Debug, Default)]
pub struct DrvInventoryOutcome {
    pub patch_index: BTreeMap<PackageKey, BTreeSet<String>>,
    pub used_drv_approximation: bool,
}

/// Collects nixpkgs CVE patches and, when requested, offline packages using runtime-edge traversal.
pub async fn collect_drv_inventory(
    walker: &mut DrvWalker,
    params: &DrvInventoryParams<'_>,
    inventory: &mut FleetInventory,
) -> Result<DrvInventoryOutcome, AuditError> {
    let mut outcome = DrvInventoryOutcome::default();

    for (name, job) in params.jobs {
        let host_ref = HostRef::new(params.hive_index, params.hive_prefix, name, &job.system);
        let walked = walker.walk_runtime(&job.drv_path);

        for drv_path in &walked {
            let Some(parsed) = walker.get(drv_path) else {
                continue;
            };
            let Some((key, _)) = package_from_drv(drv_path, parsed) else {
                continue;
            };
            if !parsed.patched_cves.is_empty() {
                outcome
                    .patch_index
                    .entry(key)
                    .or_default()
                    .extend(parsed.patched_cves.iter().cloned());
            }
        }

        if !params.populate_packages {
            continue;
        }

        if Path::new(&job.out_path).exists() {
            let paths = query_local_runtime_closure(&job.out_path).await?;
            for store_path in paths {
                if let Some((key, eco)) = parse_store_path_package(&store_path) {
                    let patches = outcome.patch_index.get(&key).cloned().unwrap_or_default();
                    inventory.record(key, eco, host_ref.clone(), patches);
                }
            }
        } else {
            outcome.used_drv_approximation = true;
            for drv_path in &walked {
                let Some(parsed) = walker.get(drv_path) else {
                    continue;
                };
                if let Some((key, eco)) = package_from_drv(drv_path, parsed) {
                    inventory.record(key, eco, host_ref.clone(), parsed.patched_cves.clone());
                }
            }
        }
    }

    Ok(outcome)
}

fn package_from_drv(drv_path: &str, parsed: &ParsedDrv) -> Option<(PackageKey, PackageEcosystem)> {
    let stripped = drv_path.strip_suffix(".drv").unwrap_or(drv_path);
    if has_non_package_extension(stripped) {
        return None;
    }
    let (key, eco) = match (parsed.pname.as_deref(), parsed.version.as_deref()) {
        (Some(p), Some(v)) if !p.is_empty() && !v.is_empty() => normalize_package(p, v)?,
        _ => parse_store_path_package(stripped)?,
    };
    let final_eco = if parsed.is_cargo_crate {
        PackageEcosystem::Rust
    } else {
        eco
    };
    Some((key, final_eco))
}

async fn query_local_runtime_closure(out_path: &str) -> Result<Vec<String>, AuditError> {
    let output = Command::new("nix-store")
        .args(["-qR", out_path])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context(SpawnSnafu {
            program: "nix-store".to_string(),
        })?;
    if !output.status.success() {
        return Err(AuditError::CommandFailed {
            program: "nix-store".to_string(),
            code: output.status.code().unwrap_or(1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

/// Parameters for collecting exact runtime store paths from live hosts.
pub struct LiveInventoryParams<'a> {
    pub hive_index: usize,
    pub hive_prefix: Option<&'a str>,
    pub selected: &'a [(&'a str, &'a NodeMeta)],
    pub concurrency: usize,
}

/// Collects exact runtime packages from live hosts via `nix-store -qR /run/current-system`.
pub async fn collect_live_inventory(
    ssh: &Arc<SshClient>,
    params: &LiveInventoryParams<'_>,
    inventory: &mut FleetInventory,
) {
    let sem = Arc::new(Semaphore::new(params.concurrency.max(1)));
    let mut tasks = JoinSet::new();

    for &(name, meta) in params.selected {
        let ssh = Arc::clone(ssh);
        let sem = Arc::clone(&sem);
        let host_ref = HostRef::new(params.hive_index, params.hive_prefix, name, &meta.system);
        let target = SshTarget::from_node(name, meta);

        tasks.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore not closed");
            let opts = SshExecOpts {
                mode: SshMode::Multiplexed,
                timeout: Some(Duration::from_secs(30)),
                stream_logs: false,
                privileged: false,
            };
            let res = ssh
                .run(&target, "nix-store -qR /run/current-system 2>/dev/null", opts)
                .await;
            (host_ref, res)
        });
    }

    while let Some(joined) = tasks.join_next().await {
        let Ok((host_ref, Ok(out))) = joined else {
            continue;
        };
        if out.exit_code != 0 {
            continue;
        }
        for line in out.stdout.lines() {
            let path = line.trim();
            if let Some((key, eco)) = parse_store_path_package(path) {
                inventory.record(key, eco, host_ref.clone(), BTreeSet::new());
            }
        }
    }
}

/// Parses a Nix store path into a normalized `(PackageKey, PackageEcosystem)` if scannable.
pub fn parse_store_path_package(store_path: &str) -> Option<(PackageKey, PackageEcosystem)> {
    let trimmed = store_path.trim();
    if trimmed.is_empty() || has_non_package_extension(trimmed) {
        return None;
    }
    let (raw_name, raw_ver) = split_store_name(trimmed);
    normalize_package(&raw_name, &raw_ver)
}

/// Normalizes raw Nix package name and version into a clean `(PackageKey, PackageEcosystem)`.
pub fn normalize_package(raw_name: &str, raw_ver: &str) -> Option<(PackageKey, PackageEcosystem)> {
    if raw_name.is_empty() || raw_ver.is_empty() || has_non_package_extension(raw_ver) {
        return None;
    }
    let (name, ecosystem) = strip_ecosystem_prefix(raw_name);
    let version = clean_version(raw_ver);
    if !is_scannable_package(name, &version) {
        return None;
    }
    Some((
        PackageKey {
            name: name.to_string(),
            version,
        },
        ecosystem,
    ))
}

fn strip_ecosystem_prefix(name: &str) -> (&str, PackageEcosystem) {
    if let Some(pkg) = strip_prefixed_version(name, "python3.") {
        return (pkg, PackageEcosystem::Python);
    }
    if let Some(pkg) = strip_prefixed_version(name, "perl") {
        return (pkg, PackageEcosystem::Perl);
    }
    if let Some(pkg) = strip_prefixed_version(name, "ruby") {
        return (pkg, PackageEcosystem::Ruby);
    }
    (name, PackageEcosystem::System)
}

fn strip_prefixed_version<'a>(name: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = name.strip_prefix(prefix)?;
    let (ver, pkg) = rest.split_once('-')?;
    if !ver.is_empty()
        && ver.as_bytes()[0].is_ascii_digit()
        && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && !pkg.is_empty()
    {
        Some(pkg)
    } else {
        None
    }
}

/// Strips nixpkgs unstable snapshot suffixes, split-output tags, and dotted distro revisions.
pub fn clean_version(raw: &str) -> String {
    let mut ver = strip_unstable_date_suffix(raw);
    // Nix split-output suffixes such as -modules or -getent sort as semver prereleases if kept.
    while let Some((head, tail)) = ver.rsplit_once('-') {
        if head.is_empty()
            || tail.is_empty()
            || tail.as_bytes()[0].is_ascii_digit()
            || is_prerelease_tail(tail)
        {
            break;
        }
        ver = head;
    }
    ver = strip_dotted_distro_revision(ver);
    ver.to_string()
}

fn strip_unstable_date_suffix(ver: &str) -> &str {
    const MARKER: &str = "-unstable-";
    if let Some(idx) = ver.find(MARKER) {
        let after = &ver[idx + MARKER.len()..];
        if is_yyyy_mm_dd(after) && idx > 0 {
            return &ver[..idx];
        }
    }
    ver
}

fn is_prerelease_tail(tail: &str) -> bool {
    let lower = tail.to_ascii_lowercase();
    for prefix in [
        "alpha", "beta", "rc", "pre", "post", "dev", "rev", "git", "svn",
    ] {
        if lower.starts_with(prefix) {
            return true;
        }
    }
    if let Some(rest) = lower.strip_prefix("pl")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    if (lower.starts_with('p') || lower.starts_with('r'))
        && lower.len() > 1
        && lower.as_bytes()[1..].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    false
}

fn strip_dotted_distro_revision(ver: &str) -> &str {
    if let Some((base, rev)) = ver.rsplit_once('-')
        && base.contains('.')
        && base.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && !rev.is_empty()
        && rev.bytes().all(|b| b.is_ascii_digit())
    {
        return base;
    }
    ver
}

fn has_non_package_extension(path: &str) -> bool {
    const EXTS: &[&str] = &[
        ".conf", ".link", ".network", ".service", ".socket", ".timer", ".mount", ".target",
        ".path", ".slice", ".rules", ".json", ".toml", ".yaml", ".yml", ".xml", ".ini", ".sh",
        ".py", ".pl", ".awk", ".sed", ".txt", ".md", ".pem", ".crt", ".key", ".pub", ".patch",
        ".diff", ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".tgz", ".zip", ".gz", ".xz",
        ".bz2", ".zst", ".crate", ".whl",
    ];
    let lower = path.to_ascii_lowercase();
    EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn is_scannable_package(name: &str, version: &str) -> bool {
    if name.is_empty() || version.is_empty() {
        return false;
    }
    if version.len() == 1 && version.as_bytes()[0].is_ascii_digit() {
        return false;
    }
    if name.starts_with("nixos-system-")
        || name.starts_with("unit-")
        || name.starts_with("etc-")
        || name.starts_with("X-Reload-Triggers")
        || name.starts_with("bootstrap-")
        || name.starts_with("stage0-")
        || name.starts_with("stage1-")
        || name.starts_with("stage2-")
        || name.starts_with("stage3-")
        || name.starts_with("stdenv-")
        || name.starts_with("tinycc-")
        || name.starts_with("mescc-")
        || matches!(
            name,
            "source" | "system-path" | "etc" | "unit" | "fc" | "nuke-refs" | "nuke-references"
        )
        || has_non_package_extension(name)
    {
        return false;
    }
    true
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxBom {
    bom_format: &'static str,
    spec_version: &'static str,
    version: u32,
    components: Vec<CycloneDxComponent>,
}

#[derive(Debug, Serialize)]
struct CycloneDxComponent {
    #[serde(rename = "type")]
    kind: &'static str,
    name: String,
    version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    purl: Option<String>,
}

/// Builds a CycloneDX 1.5 JSON SBOM string from a deduplicated `FleetInventory`.
pub fn build_cyclonedx_sbom(inventory: &FleetInventory) -> Result<String, AuditError> {
    let components: Vec<CycloneDxComponent> = inventory
        .packages
        .iter()
        .map(|(key, record)| {
            let purl = format_purl(&key.name, &key.version, &record.ecosystems);
            let needs_cpe = record.ecosystems.is_empty()
                || record.ecosystems.contains(&PackageEcosystem::System)
                || record.ecosystems.contains(&PackageEcosystem::Perl);
            let cpe = needs_cpe.then(|| format_cpe(&key.name, &key.version));
            CycloneDxComponent {
                kind: "library",
                name: key.name.clone(),
                version: key.version.clone(),
                cpe,
                purl,
            }
        })
        .collect();

    let bom = CycloneDxBom {
        bom_format: "CycloneDX",
        spec_version: "1.5",
        version: 1,
        components,
    };

    serde_json::to_string_pretty(&bom).context(ParseJsonSnafu {
        context: "CycloneDX SBOM serialization".to_string(),
    })
}

fn format_purl(
    name: &str,
    version: &str,
    ecosystems: &BTreeSet<PackageEcosystem>,
) -> Option<String> {
    if ecosystems.contains(&PackageEcosystem::Rust) {
        return Some(format!("pkg:cargo/{name}@{version}"));
    }
    if ecosystems.contains(&PackageEcosystem::Python) {
        return Some(format!("pkg:pypi/{name}@{version}"));
    }
    if ecosystems.contains(&PackageEcosystem::Ruby) {
        return Some(format!("pkg:gem/{name}@{version}"));
    }
    None
}

fn format_cpe(name: &str, version: &str) -> String {
    let clean_ver = sanitize_cpe_token(version);
    if name == "linux" {
        return format!("cpe:2.3:o:linux:linux_kernel:{clean_ver}:*:*:*:*:*:*:*");
    }
    let clean_name = sanitize_cpe_token(name);
    format!("cpe:2.3:a:*:{clean_name}:{clean_ver}:*:*:*:*:*:*:*")
}

fn sanitize_cpe_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Writes `sbom_json` to `path` for external compliance or inspection.
pub fn write_sbom_file(path: &Path, sbom_json: &str) -> Result<(), AuditError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).context(WriteSbomSnafu {
            path: path.to_path_buf(),
        })?;
    }
    std::fs::write(path, sbom_json).context(WriteSbomSnafu {
        path: path.to_path_buf(),
    })
}

#[derive(Debug, Deserialize)]
struct GrypeOutput {
    #[serde(default)]
    matches: Vec<GrypeMatch>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrypeMatch {
    vulnerability: GrypeVulnerability,
    #[serde(default)]
    related_vulnerabilities: Vec<GrypeRelatedVuln>,
    #[serde(default)]
    match_details: Vec<GrypeMatchDetail>,
    artifact: GrypeArtifact,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrypeMatchDetail {
    #[serde(default)]
    found: GrypeMatchFound,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrypeMatchFound {
    #[serde(default)]
    version_constraint: Option<String>,
    #[serde(default)]
    cpes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrypeVulnerability {
    id: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    fix: GrypeFix,
    #[serde(default)]
    data_source: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct GrypeFix {
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    state: String,
}

#[derive(Debug, Deserialize)]
struct GrypeRelatedVuln {
    id: String,
}

#[derive(Debug, Deserialize)]
struct GrypeArtifact {
    name: String,
    version: String,
}

/// Runs `grype -o json` with CycloneDX `sbom_json` on stdin and returns raw JSON output.
pub async fn run_grype_on_sbom(sbom_json: &str) -> Result<String, AuditError> {
    let mut child = Command::new("grype")
        .args(["-o", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                AuditError::MissingGrype
            } else {
                AuditError::Spawn {
                    program: "grype".to_string(),
                    source,
                }
            }
        })?;

    // Stream stdin concurrently so large SBOMs cannot fill OS pipe buffers and deadlock.
    let writer = child.stdin.take().map(|mut stdin| {
        let payload = sbom_json.as_bytes().to_vec();
        tokio::spawn(async move {
            let _ = stdin.write_all(&payload).await;
            let _ = stdin.shutdown().await;
        })
    });

    let output = child.wait_with_output().await.context(SpawnSnafu {
        program: "grype".to_string(),
    })?;
    if let Some(handle) = writer {
        let _ = handle.await;
    }

    if !output.status.success() {
        return Err(AuditError::CommandFailed {
            program: "grype".to_string(),
            code: output.status.code().unwrap_or(1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Options controlling `grype` match filtering during ingestion.
#[derive(Debug, Clone, Copy, Default)]
pub struct GrypeIngestOpts {
    pub only_fixed: bool,
    pub min_severity: Option<Severity>,
}

/// Parses `grype` JSON output, filters noise, nixpkgs patches, and suppressions, and returns hive indices with fixable CVEs.
pub fn ingest_grype_json(
    raw_json: &str,
    inventory: &FleetInventory,
    policies: &[SuppressionPolicy],
    opts: GrypeIngestOpts,
    report: &mut AuditReport,
) -> Result<BTreeSet<usize>, AuditError> {
    let parsed: GrypeOutput = serde_json::from_str(raw_json).context(ParseJsonSnafu {
        context: "grype output".to_string(),
    })?;

    let mut ingestor = GrypeIngestor {
        inventory,
        policies,
        opts,
        filtered_pairs: BTreeSet::new(),
        fixable_hives: BTreeSet::new(),
        report,
    };

    for m in &parsed.matches {
        ingestor.ingest_match(m);
    }

    Ok(ingestor.fixable_hives)
}

struct GrypeIngestor<'a> {
    inventory: &'a FleetInventory,
    policies: &'a [SuppressionPolicy],
    opts: GrypeIngestOpts,
    filtered_pairs: BTreeSet<(String, String, String)>,
    fixable_hives: BTreeSet<usize>,
    report: &'a mut AuditReport,
}

impl GrypeIngestor<'_> {
    fn ingest_match(&mut self, m: &GrypeMatch) {
        let key = PackageKey {
            name: m.artifact.name.clone(),
            version: m.artifact.version.clone(),
        };
        let Some(record) = self.inventory.packages.get(&key) else {
            return;
        };

        if self.opts.only_fixed && !m.vulnerability.fix.state.eq_ignore_ascii_case("fixed") {
            return;
        }
        if is_unbounded_match(&m.match_details)
            || is_date_version_mismatch(&key.version, &m.vulnerability.fix.versions)
        {
            return;
        }

        let found_cpes: Vec<&str> = m
            .match_details
            .iter()
            .flat_map(|d| d.found.cpes.iter().map(String::as_str))
            .collect();
        let compatible_cpes: Vec<&str> = found_cpes
            .iter()
            .copied()
            .filter(|cpe| is_compatible_cpe(&key.name, &record.ecosystems, cpe))
            .collect();
        if !found_cpes.is_empty() && compatible_cpes.is_empty() {
            return;
        }

        let all_ids = collect_vuln_ids(m);
        let display_id = all_ids
            .iter()
            .find(|id| id.starts_with("CVE-"))
            .cloned()
            .unwrap_or_else(|| m.vulnerability.id.clone());

        if all_ids
            .iter()
            .any(|id| record.patched_cves.contains(&id.to_ascii_uppercase()))
        {
            if self
                .filtered_pairs
                .insert((display_id, key.name.clone(), key.version.clone()))
            {
                self.report.patched_cves_filtered += 1;
            }
            return;
        }

        let (affected_targets, affected_hives) =
            self.collect_affected_targets(&record.hosts, &compatible_cpes, &all_ids);
        if affected_targets.is_empty() {
            return;
        }

        let severity = Severity::from_label(&m.vulnerability.severity);
        if !m.vulnerability.fix.versions.is_empty()
            && self.opts.min_severity.is_none_or(|min| severity.meets(min))
        {
            self.fixable_hives.extend(affected_hives);
        }

        let remediation = if !m.vulnerability.fix.versions.is_empty() {
            Some(format!(
                "Upgrade {} to {} (via nix flake update nixpkgs)",
                key.name,
                m.vulnerability.fix.versions.join(" / ")
            ))
        } else {
            Some(
                "Check upstream advisory or suppress in meta.audit.ignoreCves if not applicable"
                    .to_string(),
            )
        };

        self.report.add_or_merge(AuditFinding {
            id: display_id,
            severity,
            category: FindingCategory::Cve,
            title: format!("{} {}", key.name, key.version),
            detail: m.vulnerability.data_source.clone(),
            remediation,
            targets: affected_targets,
        });
    }

    fn collect_affected_targets(
        &mut self,
        hosts: &BTreeSet<HostRef>,
        compatible_cpes: &[&str],
        all_ids: &[String],
    ) -> (Vec<String>, BTreeSet<usize>) {
        let mut targets = Vec::new();
        let mut hives = BTreeSet::new();
        for host in hosts {
            if !compatible_cpes.is_empty()
                && !compatible_cpes
                    .iter()
                    .any(|cpe| cpe_matches_arch(cpe, &host.arch))
            {
                continue;
            }
            let suppressed = self.policies.get(host.hive_index).is_some_and(|p| {
                all_ids
                    .iter()
                    .any(|id| p.is_suppressed(id, Some(&host.host_key)))
            });
            if suppressed {
                self.report.suppressed_count += 1;
            } else {
                targets.push(host.display.clone());
                hives.insert(host.hive_index);
            }
        }
        (targets, hives)
    }
}

fn collect_vuln_ids(m: &GrypeMatch) -> Vec<String> {
    let mut ids = vec![m.vulnerability.id.clone()];
    for rel in &m.related_vulnerabilities {
        if !ids.contains(&rel.id) {
            ids.push(rel.id.clone());
        }
    }
    ids
}

fn is_unbounded_match(details: &[GrypeMatchDetail]) -> bool {
    if details.is_empty() {
        return false;
    }
    details.iter().all(|d| {
        d.found
            .version_constraint
            .as_deref()
            .is_none_or(|vc| vc.trim().is_empty() || vc.trim().to_ascii_lowercase().starts_with("none"))
    })
}

fn is_date_version_mismatch(pkg_ver: &str, fix_versions: &[String]) -> bool {
    if fix_versions.is_empty() || is_date_version(pkg_ver) {
        return false;
    }
    fix_versions.iter().all(|v| is_yyyy_mm_dd(v))
}

fn is_date_version(ver: &str) -> bool {
    is_yyyy_mm_dd(ver) || (ver.len() == 8 && ver.bytes().all(|b| b.is_ascii_digit()))
}

fn is_yyyy_mm_dd(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
        && s[0..4]
            .parse::<u16>()
            .is_ok_and(|yr| (1990..=2100).contains(&yr))
}

fn is_compatible_cpe(
    pkg_name: &str,
    ecosystems: &BTreeSet<PackageEcosystem>,
    cpe: &str,
) -> bool {
    let parts: Vec<&str> = cpe.split(':').collect();
    if parts.len() < 12 {
        return true;
    }
    let vendor = parts[3];
    let target_sw = parts[10];

    if is_known_vendor_collision(pkg_name, vendor) {
        return false;
    }
    target_sw_compatible(pkg_name, ecosystems, target_sw)
}

fn is_known_vendor_collision(pkg_name: &str, vendor: &str) -> bool {
    matches!(
        (pkg_name, vendor),
        ("fuse" | "fuse3", "redhat")
            | ("boost", "316solutions")
            | ("zlib", "cloudflare")
            | ("ed", "type74")
    )
}

fn target_sw_compatible(
    pkg_name: &str,
    ecosystems: &BTreeSet<PackageEcosystem>,
    target_sw: &str,
) -> bool {
    let tsw = target_sw.to_ascii_lowercase();
    if matches!(
        tsw.as_str(),
        "*" | "-" | "" | "linux" | "linux_kernel" | "gnu" | "unix" | "posix"
    ) {
        return true;
    }
    match tsw.as_str() {
        "python" => ecosystems.contains(&PackageEcosystem::Python) || pkg_name.starts_with("python"),
        "perl" => ecosystems.contains(&PackageEcosystem::Perl) || pkg_name.starts_with("perl"),
        "ruby" => ecosystems.contains(&PackageEcosystem::Ruby) || pkg_name.starts_with("ruby"),
        "rust" => {
            ecosystems.contains(&PackageEcosystem::Rust)
                || pkg_name.starts_with("rust")
                || pkg_name.starts_with("uutils")
                || pkg_name == "cargo"
        }
        "php" => pkg_name.starts_with("php"),
        "node.js" | "nodejs" => pkg_name.starts_with("node"),
        _ => false,
    }
}

fn cpe_matches_arch(cpe: &str, host_arch: &str) -> bool {
    let parts: Vec<&str> = cpe.split(':').collect();
    if parts.len() < 12 {
        return true;
    }
    let thw = parts[11].to_ascii_lowercase();
    if matches!(thw.as_str(), "*" | "-" | "") {
        return true;
    }
    match host_arch {
        "x86_64" => matches!(thw.as_str(), "x86_64" | "x64" | "amd64" | "x86"),
        "aarch64" => matches!(thw.as_str(), "arm64" | "aarch64" | "arm"),
        "armv7l" | "armv6l" => matches!(thw.as_str(), "arm" | "armv7" | "armv6"),
        "riscv64" => thw.starts_with("riscv"),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuditHiveConfig, AuditIgnoreEntry};
    use chrono::NaiveDate;

    #[test]
    fn normalizes_nix_store_paths_versions_and_ecosystems() {
        let (k, e) = parse_store_path_package(
            "/nix/store/8g6m6b5n3zvbx0p0dn0hqyg55mba0vwx-linux-6.18.65-modules",
        )
        .unwrap();
        assert_eq!(k.name, "linux");
        assert_eq!(k.version, "6.18.65");
        assert_eq!(e, PackageEcosystem::System);

        let (k, _) = parse_store_path_package(
            "/nix/store/9h3ckqq251nacaid0shslqsj636kr79i-glibc-2.44-57-getent",
        )
        .unwrap();
        assert_eq!(k.name, "glibc");
        assert_eq!(k.version, "2.44");

        let (k, _) = parse_store_path_package(
            "/nix/store/ly0qcpf7lg0nv28ydrijq070kn7idzsv-libtpms-0.10.2-unstable-2026-05-06",
        )
        .unwrap();
        assert_eq!(k.name, "libtpms");
        assert_eq!(k.version, "0.10.2");

        let (k, e) = parse_store_path_package(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-python3.12-requests-2.32.3",
        )
        .unwrap();
        assert_eq!(k.name, "requests");
        assert_eq!(k.version, "2.32.3");
        assert_eq!(e, PackageEcosystem::Python);

        let (k, _) = parse_store_path_package(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-openssh-10.6p2",
        )
        .unwrap();
        assert_eq!(k.version, "10.6p2");

        assert!(parse_store_path_package(
            "/nix/store/70rjfvybp2piqphlg07fmzbx4ali3hjc-dbus-1"
        )
        .is_none());
        assert!(parse_store_path_package(
            "/nix/store/ny1r4p3494d4s7z6wc0zxlsn07dq3dql-fc-00-nixos-cache.conf"
        )
        .is_none());
        assert!(parse_store_path_package(
            "/nix/store/pcmrarcrq6rxn9xrcqwv5rmgw3fgfqfs-publicsuffix-list-0-unstable-2026-10-22"
        )
        .is_none());
    }

    #[test]
    fn builds_cyclonedx_sbom_with_kernel_and_package_cpes() {
        let mut inv = FleetInventory::default();
        let host = HostRef::new(0, None, "web-01", "x86_64-linux");
        inv.record(
            PackageKey {
                name: "linux".into(),
                version: "6.12.4".into(),
            },
            PackageEcosystem::System,
            host.clone(),
            BTreeSet::new(),
        );
        inv.record(
            PackageKey {
                name: "openssl".into(),
                version: "3.0.14".into(),
            },
            PackageEcosystem::System,
            host.clone(),
            BTreeSet::new(),
        );
        inv.record(
            PackageKey {
                name: "nix".into(),
                version: "0.29.0".into(),
            },
            PackageEcosystem::Rust,
            host.clone(),
            BTreeSet::new(),
        );
        inv.record(
            PackageKey {
                name: "requests".into(),
                version: "2.32.3".into(),
            },
            PackageEcosystem::Python,
            host,
            BTreeSet::new(),
        );

        let sbom = build_cyclonedx_sbom(&inv).unwrap();
        assert!(sbom.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(sbom.contains("cpe:2.3:o:linux:linux_kernel:6.12.4:*"));
        assert!(sbom.contains("cpe:2.3:a:*:openssl:3.0.14:*"));
        assert!(sbom.contains("pkg:cargo/nix@0.29.0"));
        assert!(sbom.contains("pkg:pypi/requests@2.32.3"));
        assert!(!sbom.contains("cpe:2.3:a:*:nix:0.29.0"));
        assert!(!sbom.contains("cpe:2.3:a:*:requests:2.32.3"));
    }

    #[test]
    fn filters_nixpkgs_patched_suppressed_and_noisy_cpe_matches() {
        let mut inv = FleetInventory::default();
        let x86 = HostRef::new(0, None, "web-01", "x86_64-linux");
        let arm = HostRef::new(0, None, "pi-01", "aarch64-linux");

        let mut patched = BTreeSet::new();
        patched.insert("CVE-2024-5535".into());
        inv.record(
            PackageKey {
                name: "openssl".into(),
                version: "3.0.14".into(),
            },
            PackageEcosystem::System,
            x86.clone(),
            patched,
        );
        inv.record(
            PackageKey {
                name: "zlib".into(),
                version: "1.4".into(),
            },
            PackageEcosystem::System,
            x86.clone(),
            BTreeSet::new(),
        );
        inv.record(
            PackageKey {
                name: "coreutils".into(),
                version: "9.12".into(),
            },
            PackageEcosystem::System,
            x86.clone(),
            BTreeSet::new(),
        );
        inv.record(
            PackageKey {
                name: "gcc".into(),
                version: "16.2.0".into(),
            },
            PackageEcosystem::System,
            x86.clone(),
            BTreeSet::new(),
        );
        inv.record(
            PackageKey {
                name: "gcc".into(),
                version: "16.2.0".into(),
            },
            PackageEcosystem::System,
            arm,
            BTreeSet::new(),
        );
        inv.record(
            PackageKey {
                name: "fuse".into(),
                version: "3.18.2".into(),
            },
            PackageEcosystem::System,
            x86,
            BTreeSet::new(),
        );

        let mut hive_cfg = AuditHiveConfig::default();
        hive_cfg.ignore_cves.insert(
            "CVE-2024-9999".into(),
            AuditIgnoreEntry {
                reason: Some("accepted".into()),
                expires: Some("2027-01-01".into()),
            },
        );
        let policy = SuppressionPolicy::from_config(
            &hive_cfg,
            &BTreeMap::new(),
            NaiveDate::from_ymd_opt(2026, 6, 1).unwrap(),
        )
        .unwrap();

        let grype_json = r#"{
            "matches": [
                {
                    "vulnerability": { "id": "CVE-2024-5535", "severity": "High", "fix": { "versions": ["3.0.15"], "state": "fixed" } },
                    "artifact": { "name": "openssl", "version": "3.0.14" }
                },
                {
                    "vulnerability": { "id": "CVE-2024-9999", "severity": "Medium", "fix": { "versions": [], "state": "" } },
                    "artifact": { "name": "openssl", "version": "3.0.14" }
                },
                {
                    "vulnerability": { "id": "CVE-2022-3435", "severity": "Medium", "fix": { "versions": [], "state": "" } },
                    "matchDetails": [{ "found": { "versionConstraint": "none (unknown)", "cpes": ["cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"] } }],
                    "artifact": { "name": "openssl", "version": "3.0.14" }
                },
                {
                    "vulnerability": { "id": "CVE-2026-27820", "severity": "Critical", "fix": { "versions": ["3.0.1"], "state": "fixed" } },
                    "matchDetails": [{ "found": { "versionConstraint": "< 3.0.1 (unknown)", "cpes": ["cpe:2.3:a:ruby-lang:zlib:*:*:*:*:*:ruby:*:*"] } }],
                    "artifact": { "name": "zlib", "version": "1.4" }
                },
                {
                    "vulnerability": { "id": "CVE-2023-6992", "severity": "Medium", "fix": { "versions": ["2023-11-16"], "state": "fixed" } },
                    "matchDetails": [{ "found": { "versionConstraint": "< 2023-11-16 (unknown)", "cpes": ["cpe:2.3:a:cloudflare:zlib:*:*:*:*:*:*:*:*"] } }],
                    "artifact": { "name": "zlib", "version": "1.4" }
                },
                {
                    "vulnerability": { "id": "CVE-2026-35341", "severity": "Medium", "fix": { "versions": [], "state": "" } },
                    "matchDetails": [{ "found": { "versionConstraint": "<= 0.1 (unknown)", "cpes": ["cpe:2.3:a:uutils:coreutils:*:*:*:*:*:rust:*:*"] } }],
                    "artifact": { "name": "coreutils", "version": "9.12" }
                },
                {
                    "vulnerability": { "id": "CVE-2019-14900", "severity": "Medium", "fix": { "versions": ["7.8.0"], "state": "fixed" } },
                    "matchDetails": [{ "found": { "versionConstraint": "< 7.8.0 (unknown)", "cpes": ["cpe:2.3:a:redhat:fuse:*:*:*:*:*:*:*:*"] } }],
                    "artifact": { "name": "fuse", "version": "3.18.2" }
                },
                {
                    "vulnerability": { "id": "CVE-2026-40390", "severity": "High", "fix": { "versions": ["16.3.0"], "state": "fixed" } },
                    "matchDetails": [{ "found": { "versionConstraint": "< 16.3.0 (unknown)", "cpes": ["cpe:2.3:a:gnu:gcc:*:*:*:*:*:*:arm64:*"] } }],
                    "artifact": { "name": "gcc", "version": "16.2.0" }
                },
                {
                    "vulnerability": { "id": "GHSA-xxxx-yyyy", "severity": "Critical", "fix": { "versions": ["3.0.16"], "state": "fixed" }, "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2024-7777" },
                    "relatedVulnerabilities": [{ "id": "CVE-2024-7777" }],
                    "matchDetails": [{ "found": { "versionConstraint": "< 3.0.16 (unknown)", "cpes": ["cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"] } }],
                    "artifact": { "name": "openssl", "version": "3.0.14" }
                },
                {
                    "vulnerability": { "id": "CVE-2026-0001", "severity": "Low", "fix": { "versions": [], "state": "" } },
                    "matchDetails": [{ "found": { "versionConstraint": "<= 3.0.14 (unknown)", "cpes": ["cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"] } }],
                    "artifact": { "name": "openssl", "version": "3.0.14" }
                }
            ]
        }"#;

        let mut report = AuditReport::default();
        let fixable = ingest_grype_json(
            grype_json,
            &inv,
            std::slice::from_ref(&policy),
            GrypeIngestOpts::default(),
            &mut report,
        )
        .unwrap();
        report.finalize();

        assert!(fixable.contains(&0));
        assert_eq!(report.patched_cves_filtered, 1);
        assert_eq!(report.suppressed_count, 1);
        assert_eq!(report.findings.len(), 3);
        assert_eq!(report.findings[0].id, "CVE-2024-7777");
        assert_eq!(report.findings[0].targets, vec!["web-01"]);
        assert_eq!(report.findings[1].id, "CVE-2026-40390");
        assert_eq!(report.findings[1].targets, vec!["pi-01"]);
        assert_eq!(report.findings[2].id, "CVE-2026-0001");

        let mut fixed_only = AuditReport::default();
        ingest_grype_json(
            grype_json,
            &inv,
            std::slice::from_ref(&policy),
            GrypeIngestOpts {
                only_fixed: true,
                min_severity: None,
            },
            &mut fixed_only,
        )
        .unwrap();
        fixed_only.finalize();
        assert_eq!(fixed_only.findings.len(), 2);
        assert!(fixed_only.findings.iter().all(|f| f.id != "CVE-2026-0001"));
    }
}
