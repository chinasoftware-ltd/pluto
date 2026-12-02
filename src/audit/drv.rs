use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

/// Parsed metadata and runtime-edge sets extracted from a Nix `.drv` ATerm file.
#[derive(Debug, Clone)]
pub struct ParsedDrv {
    pub is_fod: bool,
    pub is_cargo_crate: bool,
    pub outputs: BTreeSet<String>,
    pub input_drvs: Vec<String>,
    pub build_only_paths: BTreeSet<String>,
    pub runtime_paths: BTreeSet<String>,
    pub pname: Option<String>,
    pub version: Option<String>,
    pub patched_cves: BTreeSet<String>,
}

impl ParsedDrv {
    fn is_build_only_child(&self, child: &Self) -> bool {
        if child.outputs.iter().any(|o| self.runtime_paths.contains(o)) {
            return false;
        }
        child
            .outputs
            .iter()
            .any(|o| self.build_only_paths.contains(o))
    }
}

/// Cached `.drv` graph walker shared across all hosts in a fleet audit.
#[derive(Debug, Default)]
pub struct DrvWalker {
    cache: HashMap<String, Option<ParsedDrv>>,
}

impl DrvWalker {
    /// Loads and caches a single `.drv` file from disk.
    pub fn load(&mut self, drv_path: &str) -> Option<&ParsedDrv> {
        if !self.cache.contains_key(drv_path) {
            let parsed = std::fs::read_to_string(drv_path)
                .ok()
                .and_then(|body| parse_drv_aterm(&body));
            self.cache.insert(drv_path.to_string(), parsed);
        }
        self.cache.get(drv_path).and_then(Option::as_ref)
    }

    /// Returns a previously cached `ParsedDrv`, if present.
    pub fn get(&self, drv_path: &str) -> Option<&ParsedDrv> {
        self.cache.get(drv_path).and_then(Option::as_ref)
    }

    /// Walks runtime-reachable derivations from `root_drv`, pruning FODs and build toolchains.
    pub fn walk_runtime(&mut self, root_drv: &str) -> Vec<String> {
        let mut visited = HashSet::new();
        let mut order = Vec::new();
        let mut stack = vec![root_drv.to_string()];

        while let Some(cur) = stack.pop() {
            if !visited.insert(cur.clone()) || should_prune_drv_path(&cur) {
                continue;
            }
            let Some(info) = self.load(&cur).cloned() else {
                continue;
            };
            if info.is_fod {
                continue;
            }
            order.push(cur);

            for child in &info.input_drvs {
                if visited.contains(child) || should_prune_drv_path(child) {
                    continue;
                }
                let Some(child_info) = self.load(child) else {
                    continue;
                };
                if child_info.is_fod || info.is_build_only_child(child_info) {
                    continue;
                }
                stack.push(child.clone());
            }
        }

        order
    }
}

/// Returns true if a `.drv` basename belongs to a bootstrap, stdenv, or build-wrapper chain.
pub fn should_prune_drv_path(drv_path: &str) -> bool {
    const PRUNE_TOKENS: &[&str] = &[
        "bootstrap-",
        "-bootstrap",
        "stdenv-",
        "-stdenv",
        "gcc-wrapper-",
        "clang-wrapper-",
        "bintools-wrapper-",
        "binutils-wrapper-",
        "-ld-wrapper-",
        "binutils-patchelfed",
        "tinycc-",
        "mes-0.",
        "mescc-",
        "stage0-",
        "stage1-",
        "stage2-",
        "stage3-",
        "-hook",
        "-setup-hook",
        "nuke-references",
        "nuke-refs",
    ];
    let base = Path::new(drv_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(drv_path);
    if base.ends_with("-builder.drv") || base.ends_with("-source.drv") {
        return true;
    }
    PRUNE_TOKENS.iter().any(|tok| base.contains(tok))
}

/// Parses a Nix `.drv` ATerm string into outputs, input derivations, env classification, and CVEs.
pub fn parse_drv_aterm(contents: &str) -> Option<ParsedDrv> {
    let mut cur = AtermCursor::new(contents);
    cur.expect_literal("Derive(")?;

    let (outputs, is_fod) = parse_outputs_list(&mut cur)?;
    cur.expect_byte(b',')?;
    let input_drvs = parse_input_drvs_list(&mut cur)?;
    cur.expect_byte(b',')?;
    let input_srcs = cur.read_string_list()?;
    cur.expect_byte(b',')?;
    let _platform = cur.read_string()?;
    cur.expect_byte(b',')?;
    let builder = cur.read_string()?;
    cur.expect_byte(b',')?;
    let _args = cur.read_string_list()?;
    cur.expect_byte(b',')?;
    let env_pairs = parse_env_list(&mut cur)?;

    let mut acc = DrvEnvAcc::default();
    extract_store_roots(&builder, &mut acc.build_only_paths);
    for src in &input_srcs {
        if src.ends_with(".patch") || src.ends_with(".diff") {
            extract_cve_ids(src, &mut acc.patched_cves);
        }
    }
    for (key, value) in env_pairs {
        acc.classify(&key, &value);
    }

    let is_cargo_crate = input_drvs
        .iter()
        .any(|d| d.contains("-crate-") && d.ends_with(".tar.gz.drv"));

    Some(ParsedDrv {
        is_fod,
        is_cargo_crate,
        outputs,
        input_drvs,
        build_only_paths: acc.build_only_paths,
        runtime_paths: acc.runtime_paths,
        pname: acc.pname,
        version: acc.version,
        patched_cves: acc.patched_cves,
    })
}

#[derive(Default)]
struct DrvEnvAcc {
    pname: Option<String>,
    version: Option<String>,
    build_only_paths: BTreeSet<String>,
    runtime_paths: BTreeSet<String>,
    patched_cves: BTreeSet<String>,
}

impl DrvEnvAcc {
    fn classify(&mut self, key: &str, value: &str) {
        if key == "pname" && !value.is_empty() {
            self.pname = Some(value.to_string());
        } else if key == "version" && !value.is_empty() {
            self.version = Some(value.to_string());
        } else if key == "patches" {
            extract_cve_ids(value, &mut self.patched_cves);
            extract_store_roots(value, &mut self.build_only_paths);
        } else if key == "__json" {
            self.parse_structured_attrs(value);
            return;
        } else if is_build_only_env(key) {
            extract_store_roots(value, &mut self.build_only_paths);
        } else if !is_output_name_env(key) {
            extract_store_roots(value, &mut self.runtime_paths);
        }
        extract_patch_file_cves(value, &mut self.patched_cves);
    }

    fn parse_structured_attrs(&mut self, raw_json: &str) {
        let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(raw_json)
        else {
            return;
        };
        if self.pname.is_none()
            && let Some(p) = map.get("pname").and_then(serde_json::Value::as_str)
            && !p.is_empty()
        {
            self.pname = Some(p.to_string());
        }
        if self.version.is_none()
            && let Some(v) = map.get("version").and_then(serde_json::Value::as_str)
            && !v.is_empty()
        {
            self.version = Some(v.to_string());
        }
        for (key, val) in &map {
            let serialized = val.to_string();
            if key == "patches" {
                extract_cve_ids(&serialized, &mut self.patched_cves);
                extract_store_roots(&serialized, &mut self.build_only_paths);
            } else if is_build_only_env(key) {
                extract_store_roots(&serialized, &mut self.build_only_paths);
            } else if !is_output_name_env(key) {
                extract_store_roots(&serialized, &mut self.runtime_paths);
            }
            extract_patch_file_cves(&serialized, &mut self.patched_cves);
        }
    }
}

fn is_build_only_env(key: &str) -> bool {
    matches!(
        key,
        "stdenv"
            | "nativeBuildInputs"
            | "depsBuildBuild"
            | "depsBuildHost"
            | "depsBuildTarget"
            | "nativeCheckInputs"
            | "checkInputs"
            | "propagatedNativeBuildInputs"
            | "src"
            | "srcs"
            | "patches"
            | "disallowedReferences"
            | "disallowedRequisites"
            | "builder"
            | "cc"
            | "CC"
            | "CXX"
            | "HOSTCC"
            | "LD"
            | "AR"
            | "AS"
            | "NM"
            | "RANLIB"
            | "OBJCOPY"
            | "OBJDUMP"
            | "STRIP"
            | "NIX_CC"
            | "NIX_BINTOOLS"
            | "defaultNativeBuildInputs"
            | "defaultBuildInputs"
            | "initialPath"
            | "shell"
            | "SHELL"
            | "CONFIG_SHELL"
            | "PATH"
            | "buildPackages"
            | "targetPackages"
            | "preConfigure"
            | "configurePhase"
            | "postConfigure"
            | "preBuild"
            | "buildPhase"
            | "postBuild"
            | "preCheck"
            | "checkPhase"
            | "postCheck"
            | "preInstall"
            | "installPhase"
            | "postInstall"
            | "preFixup"
            | "fixupPhase"
            | "postFixup"
            | "unpackPhase"
            | "patchPhase"
            | "postPatch"
            | "preUnpack"
            | "postUnpack"
            | "prePhases"
            | "postPhases"
    )
}

fn is_output_name_env(key: &str) -> bool {
    matches!(
        key,
        "out" | "outputs" | "bin" | "lib" | "dev" | "doc" | "man" | "info"
    )
}

fn extract_store_roots(text: &str, out: &mut BTreeSet<String>) {
    const PREFIX: &str = "/nix/store/";
    let mut rest = text;
    while let Some(pos) = rest.find(PREFIX) {
        let candidate = &rest[pos..];
        let after_prefix = &candidate[PREFIX.len()..];
        if after_prefix.len() > 33
            && after_prefix.as_bytes()[32] == b'-'
            && after_prefix.as_bytes()[..32]
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            let name_part = &after_prefix[33..];
            let end_rel = name_part
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '/' | '"' | '\\' | ':' | '\'' | ',' | ')' | ']' | '}' | ';')
                })
                .unwrap_or(name_part.len());
            if end_rel > 0 {
                let root = &candidate[..PREFIX.len() + 33 + end_rel];
                out.insert(root.to_string());
            }
        }
        rest = &candidate[PREFIX.len()..];
    }
}

fn extract_patch_file_cves(text: &str, out: &mut BTreeSet<String>) {
    for token in text.split(|c: char| c == '"' || c.is_whitespace()) {
        if token.ends_with(".patch") || token.ends_with(".diff") {
            extract_cve_ids(token, out);
        }
    }
}

/// Extracts all `CVE-YYYY-NNNN...` tokens (case-insensitive) into `out`.
pub fn extract_cve_ids(text: &str, out: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 12 <= bytes.len() {
        let prefix = &text[i..i + 4];
        if prefix.eq_ignore_ascii_case("cve-")
            && bytes[i + 4..i + 8].iter().all(u8::is_ascii_digit)
            && bytes[i + 8] == b'-'
        {
            let mut end = i + 9;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end - (i + 9) >= 4 {
                out.insert(text[i..end].to_ascii_uppercase());
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

fn parse_outputs_list(cur: &mut AtermCursor<'_>) -> Option<(BTreeSet<String>, bool)> {
    cur.expect_byte(b'[')?;
    let mut outputs = BTreeSet::new();
    let mut is_fod = false;
    let mut first = true;
    while cur.peek() != Some(b']') {
        if !first {
            cur.expect_byte(b',')?;
        }
        first = false;
        cur.expect_byte(b'(')?;
        let _name = cur.read_string()?;
        cur.expect_byte(b',')?;
        let path = cur.read_string()?;
        cur.expect_byte(b',')?;
        let hash_algo = cur.read_string()?;
        cur.expect_byte(b',')?;
        let _hash = cur.read_string()?;
        cur.expect_byte(b')')?;
        if !path.is_empty() {
            outputs.insert(path);
        }
        // Nix marks fixed-output derivations with a non-empty hash algorithm on the output tuple.
        if !hash_algo.is_empty() {
            is_fod = true;
        }
    }
    cur.expect_byte(b']')?;
    Some((outputs, is_fod))
}

fn parse_input_drvs_list(cur: &mut AtermCursor<'_>) -> Option<Vec<String>> {
    cur.expect_byte(b'[')?;
    let mut drvs = Vec::new();
    let mut first = true;
    while cur.peek() != Some(b']') {
        if !first {
            cur.expect_byte(b',')?;
        }
        first = false;
        cur.expect_byte(b'(')?;
        let path = cur.read_string()?;
        cur.expect_byte(b',')?;
        let _outs = cur.read_string_list()?;
        cur.expect_byte(b')')?;
        drvs.push(path);
    }
    cur.expect_byte(b']')?;
    Some(drvs)
}

fn parse_env_list(cur: &mut AtermCursor<'_>) -> Option<Vec<(String, String)>> {
    cur.expect_byte(b'[')?;
    let mut pairs = Vec::new();
    let mut first = true;
    while cur.peek() != Some(b']') {
        if !first {
            cur.expect_byte(b',')?;
        }
        first = false;
        cur.expect_byte(b'(')?;
        let key = cur.read_string()?;
        cur.expect_byte(b',')?;
        let val = cur.read_string()?;
        cur.expect_byte(b')')?;
        pairs.push((key, val));
    }
    cur.expect_byte(b']')?;
    Some(pairs)
}

struct AtermCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> AtermCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Option<()> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn expect_literal(&mut self, lit: &str) -> Option<()> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Some(())
        } else {
            None
        }
    }

    fn read_string(&mut self) -> Option<String> {
        self.expect_byte(b'"')?;
        let mut buf = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Some(String::from_utf8_lossy(&buf).into_owned());
            }
            if b == b'\\' {
                let esc = *self.bytes.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'n' => buf.push(b'\n'),
                    b'r' => buf.push(b'\r'),
                    b't' => buf.push(b'\t'),
                    other => buf.push(other),
                }
            } else {
                buf.push(b);
            }
        }
        None
    }

    fn read_string_list(&mut self) -> Option<Vec<String>> {
        self.expect_byte(b'[')?;
        let mut out = Vec::new();
        let mut first = true;
        while self.peek() != Some(b']') {
            if !first {
                self.expect_byte(b',')?;
            }
            first = false;
            out.push(self.read_string()?);
        }
        self.expect_byte(b']')?;
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fod_and_regular_aterm_derivations() {
        let fod = r#"Derive([("out","/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash-2.05b.tar.gz","sha256","deadbeef")],[],[],"x86_64-linux","/bin/sh",[],[("name","bash-2.05b.tar.gz")])"#;
        let parsed_fod = parse_drv_aterm(fod).unwrap();
        assert!(parsed_fod.is_fod);

        let regular = r#"Derive([("out","/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-openssl-3.5.9","","")],[("/nix/store/cccccccccccccccccccccccccccccccc-zlib-1.4.drv",["out"]),("/nix/store/dddddddddddddddddddddddddddddddd-cmake-3.30.drv",["out"])],["/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-CVE-2024-5535.patch"],"x86_64-linux","/nix/store/ffffffffffffffffffffffffffffffff-bash-5.3/bin/bash",[],[("buildInputs","/nix/store/11111111111111111111111111111111-zlib-1.4"),("nativeBuildInputs","/nix/store/22222222222222222222222222222222-cmake-3.30"),("patches","/nix/store/33333333333333333333333333333333-fix-cve-2024-6119.patch"),("pname","openssl"),("version","3.5.9")])"#;
        let parsed = parse_drv_aterm(regular).unwrap();
        assert!(!parsed.is_fod);
        assert_eq!(parsed.pname.as_deref(), Some("openssl"));
        assert_eq!(parsed.version.as_deref(), Some("3.5.9"));
        assert!(parsed.patched_cves.contains("CVE-2024-5535"));
        assert!(parsed.patched_cves.contains("CVE-2024-6119"));
        assert!(
            parsed
                .runtime_paths
                .contains("/nix/store/11111111111111111111111111111111-zlib-1.4")
        );
        assert!(
            parsed
                .build_only_paths
                .contains("/nix/store/22222222222222222222222222222222-cmake-3.30")
        );
        assert!(
            parsed
                .build_only_paths
                .contains("/nix/store/ffffffffffffffffffffffffffffffff-bash-5.3")
        );

        let crate_drv = r#"Derive([("out","/nix/store/11111111111111111111111111111111-nix-0.29.0","","")],[("/nix/store/22222222222222222222222222222222-crate-nix-0.29.0.tar.gz.drv",["out"])],[],"x86_64-linux","/bin/sh",[],[("name","nix-0.29.0")])"#;
        let parsed_crate = parse_drv_aterm(crate_drv).unwrap();
        assert!(parsed_crate.is_cargo_crate);
    }

    #[test]
    fn parses_structured_attrs_json_env() {
        let structured = r#"Derive([("out","/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.12.0","","")],[],[],"x86_64-linux","/bin/sh",[],[("__json","{\"pname\":\"curl\",\"version\":\"8.12.0\",\"buildInputs\":[\"/nix/store/11111111111111111111111111111111-openssl-3.5.9\"],\"nativeBuildInputs\":[\"/nix/store/22222222222222222222222222222222-pkg-config-0.29\"]}")])"#;
        let parsed = parse_drv_aterm(structured).unwrap();
        assert_eq!(parsed.pname.as_deref(), Some("curl"));
        assert_eq!(parsed.version.as_deref(), Some("8.12.0"));
        assert!(
            parsed
                .runtime_paths
                .contains("/nix/store/11111111111111111111111111111111-openssl-3.5.9")
        );
        assert!(
            parsed
                .build_only_paths
                .contains("/nix/store/22222222222222222222222222222222-pkg-config-0.29")
        );
    }

    #[test]
    fn keeps_multi_output_child_when_any_output_is_runtime() {
        let mut parent = ParsedDrv {
            is_fod: false,
            is_cargo_crate: false,
            outputs: BTreeSet::new(),
            input_drvs: Vec::new(),
            build_only_paths: BTreeSet::from([
                "/nix/store/11111111111111111111111111111111-openssl-3.5.9-dev".to_string(),
            ]),
            runtime_paths: BTreeSet::from([
                "/nix/store/22222222222222222222222222222222-openssl-3.5.9".to_string(),
            ]),
            pname: None,
            version: None,
            patched_cves: BTreeSet::new(),
        };
        let multi_out_child = ParsedDrv {
            is_fod: false,
            is_cargo_crate: false,
            outputs: BTreeSet::from([
                "/nix/store/11111111111111111111111111111111-openssl-3.5.9-dev".to_string(),
                "/nix/store/22222222222222222222222222222222-openssl-3.5.9".to_string(),
            ]),
            input_drvs: Vec::new(),
            build_only_paths: BTreeSet::new(),
            runtime_paths: BTreeSet::new(),
            pname: Some("openssl".into()),
            version: Some("3.5.9".into()),
            patched_cves: BTreeSet::new(),
        };
        assert!(!parent.is_build_only_child(&multi_out_child));

        parent.runtime_paths.clear();
        assert!(parent.is_build_only_child(&multi_out_child));
    }

    #[test]
    fn prunes_bootstrap_stdenv_and_wrapper_drvs() {
        assert!(should_prune_drv_path(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bootstrap-stage0-stdenv-linux.drv"
        ));
        assert!(should_prune_drv_path(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-gcc-wrapper-15.3.0.drv"
        ));
        assert!(should_prune_drv_path(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash-2.05b-builder.drv"
        ));
        assert!(!should_prune_drv_path(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-openssl-3.5.9.drv"
        ));
    }
}
