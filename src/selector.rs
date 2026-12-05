use std::collections::{BTreeMap, HashSet};

use globset::{Glob, GlobMatcher};
use snafu::ResultExt;

use crate::config::NodeMeta;
use crate::error::{InvalidGlobSnafu, SelectorError};

/// Compiled host and wave selector built from `--on` and `--wave` flags.
#[derive(Debug, Clone, Default)]
pub struct HostSelector {
    include_hosts: Vec<GlobMatcher>,
    include_tags: Vec<GlobMatcher>,
    exclude_hosts: Vec<GlobMatcher>,
    exclude_tags: Vec<GlobMatcher>,
    waves: HashSet<i32>,
}

impl HostSelector {
    /// Parses `--on` selector expressions and `--wave` filters.
    pub fn parse(on_specs: &[String], waves: &[i32]) -> Result<Self, SelectorError> {
        let mut selector = Self {
            waves: waves.iter().copied().collect(),
            ..Self::default()
        };

        for raw_spec in on_specs {
            for raw_term in raw_spec.split(',') {
                let term = raw_term.trim();
                if term.is_empty() {
                    return Err(SelectorError::EmptyTerm {
                        raw: raw_spec.clone(),
                    });
                }

                if let Some(rest) = term.strip_prefix('!') {
                    if rest.is_empty() {
                        return Err(SelectorError::EmptyExclusion {
                            raw: raw_spec.clone(),
                        });
                    }
                    if let Some(tag_pat) = rest.strip_prefix('@') {
                        selector.exclude_tags.push(compile_tag(tag_pat, raw_spec)?);
                    } else {
                        selector.exclude_hosts.push(compile_glob(rest)?);
                    }
                } else if let Some(tag_pat) = term.strip_prefix('@') {
                    selector.include_tags.push(compile_tag(tag_pat, raw_spec)?);
                } else {
                    selector.include_hosts.push(compile_glob(term)?);
                }
            }
        }

        Ok(selector)
    }

    /// Returns true when candidate host names can be pruned before evaluating full `nodeMeta`.
    pub fn can_prefilter_by_name(&self) -> bool {
        !self.exclude_hosts.is_empty()
            || (!self.include_hosts.is_empty() && self.include_tags.is_empty())
    }

    /// Evaluates host-name-only inclusion/exclusion rules so unrelated hosts can skip evaluation.
    pub fn matches_name_prefilter(&self, name: &str) -> bool {
        if self.exclude_hosts.iter().any(|m| m.is_match(name)) {
            return false;
        }
        if !self.include_hosts.is_empty() && self.include_tags.is_empty() {
            return self.include_hosts.iter().any(|m| m.is_match(name));
        }
        true
    }

    /// Returns true if the host is enabled and matches all configured filters.
    pub fn matches(&self, name: &str, meta: &NodeMeta) -> bool {
        if !meta.enable {
            return false;
        }
        if !self.waves.is_empty() && !self.waves.contains(&meta.wave) {
            return false;
        }
        if self.exclude_hosts.iter().any(|m| m.is_match(name)) {
            return false;
        }
        if self
            .exclude_tags
            .iter()
            .any(|m| meta.tags.iter().any(|t| m.is_match(t)))
        {
            return false;
        }

        let has_includes = !self.include_hosts.is_empty() || !self.include_tags.is_empty();
        if !has_includes {
            return true;
        }

        let host_matched = self.include_hosts.iter().any(|m| m.is_match(name));
        let tag_matched = self
            .include_tags
            .iter()
            .any(|m| meta.tags.iter().any(|t| m.is_match(t)));
        host_matched || tag_matched
    }

    /// Filters a map of nodes, returning matching `(name, meta)` pairs in name order.
    pub fn filter<'a>(&self, nodes: &'a BTreeMap<String, NodeMeta>) -> Vec<(&'a str, &'a NodeMeta)> {
        nodes
            .iter()
            .filter(|(name, meta)| self.matches(name, meta))
            .map(|(name, meta)| (name.as_str(), meta))
            .collect()
    }
}

fn compile_tag(pattern: &str, raw_spec: &str) -> Result<GlobMatcher, SelectorError> {
    if pattern.is_empty() {
        return Err(SelectorError::EmptyTag {
            raw: raw_spec.to_string(),
        });
    }
    compile_glob(pattern)
}

fn compile_glob(pattern: &str) -> Result<GlobMatcher, SelectorError> {
    let glob = Glob::new(pattern).context(InvalidGlobSnafu {
        pattern: pattern.to_string(),
    })?;
    Ok(glob.compile_matcher())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{MagicRollbackConfig, NodeAuditConfig};

    fn make_node(wave: i32, tags: &[&str], enable: bool) -> NodeMeta {
        NodeMeta {
            enable,
            host: "host.internal".to_string(),
            user: None,
            port: None,
            proxy_jump: None,
            ssh_opts: Vec::new(),
            tags: tags.iter().map(|s| (*s).to_string()).collect(),
            wave,
            build_local: None,
            build_on_target: false,
            system: "x86_64-linux".to_string(),
            nixos_release: None,
            attic: None,
            magic_rollback: MagicRollbackConfig {
                enable: true,
                activate_timeout_secs: 120,
                soak_secs: 10,
            },
            watch_units: Vec::new(),
            checks: BTreeMap::new(),
            audit: NodeAuditConfig::default(),
        }
    }

    fn sample_nodes() -> BTreeMap<String, NodeMeta> {
        BTreeMap::from([
            ("raspi-01".to_string(), make_node(0, &["canary", "arm64"], true)),
            ("nuc-01".to_string(), make_node(0, &["canary", "x86"], true)),
            ("web-01".to_string(), make_node(1, &["prod", "web"], true)),
            ("web-02".to_string(), make_node(1, &["prod", "web"], true)),
            ("web-03".to_string(), make_node(2, &["prod", "web"], true)),
            ("disabled-01".to_string(), make_node(1, &["prod"], false)),
        ])
    }

    fn names<'a>(matched: Vec<(&'a str, &'a NodeMeta)>) -> Vec<&'a str> {
        matched.into_iter().map(|(name, _)| name).collect()
    }

    #[test]
    fn selects_all_enabled_when_empty() {
        let nodes = sample_nodes();
        let sel = HostSelector::parse(&[], &[]).unwrap();
        assert_eq!(
            names(sel.filter(&nodes)),
            vec!["nuc-01", "raspi-01", "web-01", "web-02", "web-03"]
        );
    }

    #[test]
    fn matches_globs_tags_and_exclusions() {
        let nodes = sample_nodes();

        let sel = HostSelector::parse(&["@prod,!web-03".to_string()], &[]).unwrap();
        assert_eq!(names(sel.filter(&nodes)), vec!["web-01", "web-02"]);

        let sel_glob = HostSelector::parse(&["web-0[13]".to_string()], &[]).unwrap();
        assert_eq!(names(sel_glob.filter(&nodes)), vec!["web-01", "web-03"]);

        let sel_excl_only = HostSelector::parse(&["!@canary".to_string()], &[]).unwrap();
        assert_eq!(
            names(sel_excl_only.filter(&nodes)),
            vec!["web-01", "web-02", "web-03"]
        );
    }

    #[test]
    fn combines_wave_and_on_filters() {
        let nodes = sample_nodes();
        let sel = HostSelector::parse(&["@prod".to_string()], &[1]).unwrap();
        assert_eq!(names(sel.filter(&nodes)), vec!["web-01", "web-02"]);
    }

    #[test]
    fn prefilters_by_host_name_when_safe() {
        let host_only = HostSelector::parse(&["web-*".to_string()], &[1]).unwrap();
        assert!(host_only.can_prefilter_by_name());
        assert!(host_only.matches_name_prefilter("web-01"));
        assert!(!host_only.matches_name_prefilter("raspi-01"));

        let excl_only = HostSelector::parse(&["!broken-01".to_string()], &[]).unwrap();
        assert!(excl_only.can_prefilter_by_name());
        assert!(!excl_only.matches_name_prefilter("broken-01"));
        assert!(excl_only.matches_name_prefilter("web-01"));

        let tag_only = HostSelector::parse(&["@prod".to_string()], &[]).unwrap();
        assert!(!tag_only.can_prefilter_by_name());

        let tag_and_host = HostSelector::parse(&["@prod,raspi-01".to_string()], &[]).unwrap();
        assert!(!tag_and_host.can_prefilter_by_name());

        let tag_with_excl = HostSelector::parse(&["@prod,!broken-01".to_string()], &[]).unwrap();
        assert!(tag_with_excl.can_prefilter_by_name());
        assert!(!tag_with_excl.matches_name_prefilter("broken-01"));
        assert!(tag_with_excl.matches_name_prefilter("web-01"));
    }

    #[test]
    fn rejects_malformed_terms() {
        assert!(matches!(
            HostSelector::parse(&["".to_string()], &[]),
            Err(SelectorError::EmptyTerm { .. })
        ));
        assert!(matches!(
            HostSelector::parse(&["!".to_string()], &[]),
            Err(SelectorError::EmptyExclusion { .. })
        ));
        assert!(matches!(
            HostSelector::parse(&["@".to_string()], &[]),
            Err(SelectorError::EmptyTag { .. })
        ));
        assert!(matches!(
            HostSelector::parse(&["[unclosed".to_string()], &[]),
            Err(SelectorError::InvalidGlob { .. })
        ));
    }
}
