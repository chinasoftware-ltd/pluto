/// CycloneDX SBOM generation, `.drv` patch filtering, and `grype` CVE scanning.
pub mod cve;
/// Nix `.drv` ATerm parser and runtime-edge closure walker.
pub mod drv;
/// NixOS posture invariants, `flake.lock` freshness, and live drift checks.
pub mod posture;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write};

use chrono::NaiveDate;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::config::{AuditHiveConfig, AuditIgnoreEntry, NodeMeta};
use crate::error::AuditError;

/// Severity level assigned to an audit finding or CI gate threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    /// Returns numeric priority where higher values indicate more severe findings.
    pub fn rank(self) -> u8 {
        match self {
            Self::Critical => 4,
            Self::High => 3,
            Self::Medium => 2,
            Self::Low => 1,
            Self::Info => 0,
        }
    }

    /// Returns whether this severity meets or exceeds `threshold`.
    pub fn meets(self, threshold: Self) -> bool {
        self.rank() >= threshold.rank()
    }

    /// Parses a scanner severity label (case-insensitive) into `Severity`.
    pub fn from_label(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" => Self::Medium,
            "low" => Self::Low,
            _ => Self::Info,
        }
    }

    fn ansi_code(self) -> &'static str {
        match self {
            Self::Critical => "31;1",
            Self::High => "31",
            Self::Medium => "33",
            Self::Low => "36",
            Self::Info => "90",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        };
        f.pad(label)
    }
}

/// High-level category of an audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingCategory {
    Cve,
    Posture,
    Drift,
    Lock,
    Policy,
}

/// Single deduplicated finding mapped across affected targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditFinding {
    pub id: String,
    pub severity: Severity,
    pub category: FindingCategory,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    pub targets: Vec<String>,
}

/// Local remediation action executed when `pluto audit --fix` is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppliedFix {
    pub hive: String,
    pub input: String,
    pub changed: bool,
    pub detail: String,
}

/// Aggregated result of a `pluto audit` run across one or more hives.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditReport {
    pub hives_scanned: usize,
    pub hosts_scanned: usize,
    pub cve_scanned: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub used_drv_approximation: bool,
    pub packages_scanned: usize,
    pub suppressed_count: usize,
    pub patched_cves_filtered: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fixes_applied: Vec<AppliedFix>,
    pub findings: Vec<AuditFinding>,
}

impl AuditReport {
    /// Inserts `finding`, merging target lists when an identical finding already exists.
    pub fn add_or_merge(&mut self, finding: AuditFinding) {
        if let Some(existing) = self.findings.iter_mut().find(|f| {
            f.id == finding.id
                && f.severity == finding.severity
                && f.category == finding.category
                && f.title == finding.title
                && f.detail == finding.detail
        }) {
            let mut merged: BTreeSet<String> = existing.targets.iter().cloned().collect();
            merged.extend(finding.targets);
            existing.targets = merged.into_iter().collect();
            return;
        }
        self.findings.push(finding);
    }

    /// Deduplicates targets and sorts findings from highest to lowest severity.
    pub fn finalize(&mut self) {
        for finding in &mut self.findings {
            let dedup: BTreeSet<String> = finding.targets.drain(..).collect();
            finding.targets = dedup.into_iter().collect();
        }
        self.findings.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| a.category.cmp(&b.category))
                .then_with(|| a.id.cmp(&b.id))
                .then_with(|| a.title.cmp(&b.title))
        });
    }

    /// Keeps only findings whose severity meets or exceeds `min`.
    pub fn filter_min_severity(&mut self, min: Severity) {
        self.findings.retain(|f| f.severity.meets(min));
    }

    /// Returns the number of findings whose severity meets or exceeds `min`.
    pub fn count_at_or_above(&self, min: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity.meets(min))
            .count()
    }

    /// Formats the report for human-readable terminal output.
    pub fn format_plain(&self, no_color: bool) -> String {
        let mut out = String::new();
        if self.findings.is_empty() {
            let ok = paint("✓", "32;1", no_color);
            let _ = writeln!(out, "{ok} No audit findings.");
            append_footer(&mut out, self, no_color);
            return out;
        }

        for finding in &self.findings {
            let sev_tag = format!("{:<8}", finding.severity);
            let sev = paint(&sev_tag, finding.severity.ansi_code(), no_color);
            let id = paint(&finding.id, "1", no_color);
            let _ = writeln!(out, "{sev}  {id}  {}", finding.title);

            if !finding.targets.is_empty() {
                let targets = format_target_list(&finding.targets);
                let label = paint("targets:", "90", no_color);
                let _ = writeln!(out, "          {label} {targets}");
            }
            if let Some(detail) = &finding.detail
                && !detail.is_empty()
            {
                let label = paint("detail:", "90", no_color);
                let _ = writeln!(out, "          {label} {detail}");
            }
            if let Some(fix) = &finding.remediation
                && !fix.is_empty()
            {
                let label = paint("fix:", "90", no_color);
                let _ = writeln!(out, "          {label} {fix}");
            }
        }

        out.push('\n');
        append_footer(&mut out, self, no_color);
        out
    }
}

fn append_footer(out: &mut String, report: &AuditReport, no_color: bool) {
    let counts = severity_counts(&report.findings);
    let mut parts = vec![format!(
        "Scanned {} host(s) across {} hive(s)",
        report.hosts_scanned, report.hives_scanned
    )];
    if report.cve_scanned {
        parts.push(format!("{} unique package(s)", report.packages_scanned));
    }
    if report.patched_cves_filtered > 0 {
        parts.push(format!(
            "{} nixpkgs-patched CVE(s) filtered",
            report.patched_cves_filtered
        ));
    }
    if report.suppressed_count > 0 {
        parts.push(format!("{} suppressed", report.suppressed_count));
    }
    let _ = writeln!(out, "{}", paint(&parts.join(", "), "90", no_color));

    if !counts.is_empty() {
        let _ = writeln!(out, "Findings: {}", counts.join(", "));
    }
    if report.used_drv_approximation {
        let note = "Note: offline .drv scan may include build-time dependencies. Use --live --cve for exact runtime closures.";
        let _ = writeln!(out, "{}", paint(note, "90", no_color));
    }
    if !report.fixes_applied.is_empty() {
        out.push('\n');
        let _ = writeln!(out, "Applied fixes:");
        let hive_w = report
            .fixes_applied
            .iter()
            .map(|f| f.hive.chars().count())
            .max()
            .unwrap_or(0);
        for fix in &report.fixes_applied {
            let icon = if fix.changed {
                paint("✓", "32;1", no_color)
            } else {
                paint("-", "90", no_color)
            };
            let padded = format!("{:<hive_w$}", fix.hive);
            let _ = writeln!(out, "  {icon} {}  {}", paint(&padded, "1", no_color), fix.detail);
        }
        if report.fixes_applied.iter().any(|f| f.changed) {
            let next = "Next: review flake.lock and run 'pluto diff' / 'pluto apply' to roll out.";
            let _ = writeln!(out, "{}", paint(next, "90", no_color));
        }
    }
}

fn severity_counts(findings: &[AuditFinding]) -> Vec<String> {
    let order = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];
    let mut parts = Vec::new();
    for sev in order {
        let count = findings.iter().filter(|f| f.severity == sev).count();
        if count > 0 {
            parts.push(format!("{count} {sev}"));
        }
    }
    parts
}

fn format_target_list(targets: &[String]) -> String {
    const MAX_SHOWN: usize = 8;
    if targets.len() <= MAX_SHOWN {
        return targets.join(", ");
    }
    let shown = targets[..MAX_SHOWN].join(", ");
    format!("{shown} (+{} more)", targets.len() - MAX_SHOWN)
}

fn paint(text: &str, code: &str, no_color: bool) -> String {
    if no_color {
        text.to_string()
    } else {
        format!("\x1b[{code}m{text}\x1b[0m")
    }
}

/// Active and expired suppressions compiled from `meta.audit` and per-host `deployment.audit`.
#[derive(Debug, Clone)]
pub struct SuppressionPolicy {
    hive_active: BTreeSet<String>,
    host_active: BTreeMap<String, BTreeSet<String>>,
    expired: Vec<(String, String)>,
}

impl SuppressionPolicy {
    /// Builds a suppression policy for one hive, validating any `YYYY-MM-DD` expiry dates.
    pub fn from_config(
        hive_cfg: &AuditHiveConfig,
        nodes: &BTreeMap<String, NodeMeta>,
        today: NaiveDate,
    ) -> Result<Self, AuditError> {
        let mut hive_active = BTreeSet::new();
        let mut expired = Vec::new();

        for (id, entry) in hive_cfg.ignore.iter().chain(hive_cfg.ignore_cves.iter()) {
            classify_entry(id, entry, today, &mut hive_active, &mut expired)?;
        }

        let mut host_active = BTreeMap::new();
        for (name, meta) in nodes {
            if !meta.audit.ignore.is_empty() {
                host_active.insert(
                    name.clone(),
                    meta.audit.ignore.iter().cloned().collect(),
                );
            }
        }

        Ok(Self {
            hive_active,
            host_active,
            expired,
        })
    }

    /// Returns true if `id` is suppressed at the hive level or for `host`.
    pub fn is_suppressed(&self, id: &str, host: Option<&str>) -> bool {
        if self.hive_active.contains(id) {
            return true;
        }
        if let Some(h) = host
            && let Some(set) = self.host_active.get(h)
            && set.contains(id)
        {
            return true;
        }
        false
    }

    /// Emits `expired-suppression` policy findings for any expired hive-level suppressions.
    pub fn emit_expired_findings(&self, hive_label: &str, report: &mut AuditReport) {
        for (id, date) in &self.expired {
            report.add_or_merge(AuditFinding {
                id: "expired-suppression".to_string(),
                severity: Severity::Medium,
                category: FindingCategory::Policy,
                title: format!("Audit suppression '{id}' expired on {date}"),
                detail: None,
                remediation: Some("Re-verify the risk and update or remove the suppression in meta.audit".to_string()),
                targets: vec![hive_label.to_string()],
            });
        }
    }
}

fn classify_entry(
    id: &str,
    entry: &AuditIgnoreEntry,
    today: NaiveDate,
    active: &mut BTreeSet<String>,
    expired: &mut Vec<(String, String)>,
) -> Result<(), AuditError> {
    if let Some(raw_date) = &entry.expires {
        let parsed = NaiveDate::parse_from_str(raw_date.trim(), "%Y-%m-%d").map_err(|_| {
            AuditError::InvalidExpiryDate {
                id: id.to_string(),
                raw: raw_date.clone(),
            }
        })?;
        if today > parsed {
            expired.push((id.to_string(), raw_date.trim().to_string()));
            return Ok(());
        }
    }
    active.insert(id.to_string());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{MagicRollbackConfig, NodeAuditConfig};

    #[test]
    fn merges_targets_and_sorts_findings_by_severity() {
        let mut report = AuditReport {
            hives_scanned: 1,
            hosts_scanned: 2,
            ..AuditReport::default()
        };
        report.add_or_merge(AuditFinding {
            id: "magic-rollback-disabled".into(),
            severity: Severity::Low,
            category: FindingCategory::Posture,
            title: "Magic rollback is disabled".into(),
            detail: None,
            remediation: None,
            targets: vec!["web-02".into()],
        });
        report.add_or_merge(AuditFinding {
            id: "firewall-disabled".into(),
            severity: Severity::High,
            category: FindingCategory::Posture,
            title: "Firewall is disabled".into(),
            detail: None,
            remediation: Some("Set networking.firewall.enable = true".into()),
            targets: vec!["web-02".into()],
        });
        report.add_or_merge(AuditFinding {
            id: "firewall-disabled".into(),
            severity: Severity::High,
            category: FindingCategory::Posture,
            title: "Firewall is disabled".into(),
            detail: None,
            remediation: Some("Set networking.firewall.enable = true".into()),
            targets: vec!["web-01".into()],
        });
        report.finalize();

        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.findings[0].id, "firewall-disabled");
        assert_eq!(report.findings[0].targets, vec!["web-01", "web-02"]);
        assert_eq!(report.count_at_or_above(Severity::High), 1);
        assert_eq!(report.count_at_or_above(Severity::Low), 2);

        let rendered = report.format_plain(true);
        assert!(rendered.contains("high      firewall-disabled"));
        assert!(rendered.contains("targets: web-01, web-02"));
        assert!(rendered.contains("Findings: 1 high, 1 low"));
    }

    #[test]
    fn enforces_active_and_expired_suppressions() {
        let mut hive_cfg = AuditHiveConfig::default();
        hive_cfg.ignore.insert(
            "firewall-disabled".into(),
            AuditIgnoreEntry {
                reason: Some("behind hardware firewall".into()),
                expires: Some("2027-01-01".into()),
            },
        );
        hive_cfg.ignore_cves.insert(
            "CVE-2024-0001".into(),
            AuditIgnoreEntry {
                reason: Some("temporary".into()),
                expires: Some("2026-01-01".into()),
            },
        );

        let mut nodes = BTreeMap::new();
        nodes.insert(
            "web-01".into(),
            NodeMeta {
                enable: true,
                host: "web-01".into(),
                user: None,
                port: None,
                proxy_jump: None,
                ssh_opts: Vec::new(),
                tags: Vec::new(),
                wave: 1,
                build_local: None,
                build_on_target: false,
                system: "x86_64-linux".into(),
                nixos_release: None,
                attic: None,
                magic_rollback: MagicRollbackConfig {
                    enable: true,
                    activate_timeout_secs: 120,
                    soak_secs: 10,
                },
                watch_units: Vec::new(),
                checks: BTreeMap::new(),
                audit: NodeAuditConfig {
                    ignore: vec!["ssh-password-auth".into()],
                },
            },
        );

        let today = NaiveDate::from_ymd_opt(2026, 6, 1).unwrap();
        let policy = SuppressionPolicy::from_config(&hive_cfg, &nodes, today).unwrap();
        assert!(policy.is_suppressed("firewall-disabled", Some("web-01")));
        assert!(policy.is_suppressed("ssh-password-auth", Some("web-01")));
        assert!(!policy.is_suppressed("ssh-password-auth", Some("web-02")));
        assert!(!policy.is_suppressed("CVE-2024-0001", Some("web-01")));

        let mut report = AuditReport::default();
        policy.emit_expired_findings("prod", &mut report);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].id, "expired-suppression");
    }
}
