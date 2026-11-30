//! Filesystem checks. Every function in this module only reads.

use std::fs;
use std::path::{Path, PathBuf};

use enki_proto::load_bridges_yaml;

/// What Guardian found. An empty error list is a clean report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyReport {
    pub findings: Vec<Finding>,
}

impl PolicyReport {
    pub fn is_clean(&self) -> bool {
        self.findings
            .iter()
            .all(|finding| finding.severity != Severity::Error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
}

impl Finding {
    fn error(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    #[error("failed to read {path}: {message}")]
    Io { path: PathBuf, message: String },
}

const EXPECTED_MEMBERS: &[&str] = &["proto", "agent", "relay", "server", "guardian"];

const ALLOWED_DIRECT_DEPS: &[&str] = &[
    "chacha20poly1305",
    "ed25519-dalek",
    "enki-agent",
    "enki-guardian",
    "enki-proto",
    "enki-relay",
    "enki-server",
    "getrandom",
    "rcgen",
    "rustls",
    "serde",
    "serde_yaml",
    "sha2",
    "thiserror",
    "tokio",
    "tokio-postgres",
    "tokio-rustls",
    "x25519-dalek",
    "zeroize",
];

/// Read the workspace and report policy violations. Does not write, merge, or sign.
pub fn check_repository(root: &Path) -> Result<PolicyReport, CheckError> {
    let mut findings = Vec::new();
    check_license(root, &mut findings)?;
    check_workspace(root, &mut findings)?;
    check_dependencies(root, &mut findings)?;
    check_lockfile(root, &mut findings)?;
    check_sources(root, &mut findings)?;
    check_ci(root, &mut findings)?;
    check_agent_policy(root, &mut findings)?;
    check_bridges(root, &mut findings)?;
    check_adr(root, &mut findings)?;
    check_key_hierarchy(root, &mut findings)?;
    check_schema_snapshot(root, &mut findings)?;
    check_relay_opacity(root, &mut findings)?;
    findings.sort_by(|left, right| {
        left.code
            .cmp(right.code)
            .then_with(|| left.message.cmp(&right.message))
    });
    Ok(PolicyReport { findings })
}

fn check_license(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    match read_optional(&root.join("LICENSE"))? {
        Some(text) if text.contains("Apache License") && text.contains("Version 2.0") => {}
        Some(_) => findings.push(Finding::error(
            "license",
            "LICENSE is not the Apache License, Version 2.0",
        )),
        None => findings.push(Finding::error("license", "LICENSE is missing")),
    }
    Ok(())
}

fn check_workspace(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let Some(text) = read_optional(&root.join("Cargo.toml"))? else {
        findings.push(Finding::error(
            "workspace-members",
            "root Cargo.toml is missing",
        ));
        return Ok(());
    };
    match workspace_members(&text) {
        Some(members)
            if members
                .iter()
                .map(String::as_str)
                .eq(EXPECTED_MEMBERS.iter().copied()) => {}
        Some(members) => findings.push(Finding::error(
            "workspace-members",
            format!("workspace members are {members:?}, expected {EXPECTED_MEMBERS:?}"),
        )),
        None => findings.push(Finding::error(
            "workspace-members",
            "workspace members list is missing",
        )),
    }
    for member in EXPECTED_MEMBERS {
        let path = root.join(member).join("Cargo.toml");
        match read_optional(&path)? {
            Some(manifest) if manifest.contains("license.workspace = true") => {}
            Some(_) => findings.push(Finding::error(
                "crate-license",
                format!("{member}/Cargo.toml must inherit the Apache-2.0 workspace license"),
            )),
            None => findings.push(Finding::error(
                "crate-license",
                format!("{member}/Cargo.toml is missing"),
            )),
        }
    }
    Ok(())
}

fn check_dependencies(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let mut manifests = vec![root.join("Cargo.toml")];
    for member in EXPECTED_MEMBERS {
        manifests.push(root.join(member).join("Cargo.toml"));
    }
    for path in manifests {
        let Some(text) = read_optional(&path)? else {
            continue;
        };
        for name in dependency_names(&text) {
            if is_forbidden(&name) {
                findings.push(Finding::error(
                    "dependency",
                    format!("{} names forbidden crate {name}", display_path(&path)),
                ));
            } else if !ALLOWED_DIRECT_DEPS.contains(&name.as_str()) {
                findings.push(Finding::error(
                    "dependency",
                    format!(
                        "{} direct dependency {name} is not on the permissive allowlist",
                        display_path(&path)
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn check_lockfile(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let Some(text) = read_optional(&root.join("Cargo.lock"))? else {
        findings.push(Finding::error(
            "lockfile",
            "Cargo.lock is missing; the workspace must pin its permissive crates",
        ));
        return Ok(());
    };
    for name in lock_package_names(&text) {
        if is_forbidden(&name) {
            findings.push(Finding::error(
                "lockfile",
                format!("Cargo.lock contains forbidden package {name}"),
            ));
        }
    }
    Ok(())
}

fn check_sources(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let mut files = Vec::new();
    for member in EXPECTED_MEMBERS {
        collect_rust_files(&root.join(member), &mut files)?;
    }
    for path in files {
        let text = read_to_string(&path)?;
        for snippet in tls_bypass_snippets() {
            if text.contains(snippet) {
                findings.push(Finding::error(
                    "tls-bypass",
                    format!(
                        "{} contains a TLS verification bypass ({snippet})",
                        display_path(&path)
                    ),
                ));
            }
        }
        for snippet in forbidden_network_snippets() {
            if text.contains(snippet) {
                findings.push(Finding::error(
                    "network",
                    format!("{} contains {snippet}", display_path(&path)),
                ));
            }
        }
        if uses_sockets(&text) && !loopback_only(&text) {
            findings.push(Finding::error(
                "network",
                format!(
                    "{} opens a socket without binding and dialing 127.0.0.1 only",
                    display_path(&path)
                ),
            ));
        }
    }
    Ok(())
}

fn check_ci(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let path = root.join(".github/workflows/ci.yml");
    let Some(text) = read_optional(&path)? else {
        findings.push(Finding::error("ci", ".github/workflows/ci.yml is missing"));
        return Ok(());
    };
    for needle in [
        "cargo test --workspace",
        "cargo clippy --workspace --all-targets -- -D warnings",
        "cargo run -p guardian -- audit",
        "cargo build --locked --release -p enki-server --bin enki-server",
        "sha256sum",
        "id-token: write",
    ] {
        if !text.contains(needle) {
            findings.push(Finding::error(
                "ci",
                format!(".github/workflows/ci.yml is missing `{needle}`"),
            ));
        }
    }
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("uses:") else {
            continue;
        };
        let uses = rest.trim().trim_matches('"');
        let Some((_, revision)) = uses.split_once('@') else {
            findings.push(Finding::error(
                "ci",
                format!("GitHub action is not pinned by commit SHA: {uses}"),
            ));
            continue;
        };
        let sha = revision.split_whitespace().next().unwrap_or("");
        if sha.len() != 40 || !sha.chars().all(|character| character.is_ascii_hexdigit()) {
            findings.push(Finding::error(
                "ci",
                format!("GitHub action pin must be a full commit SHA: {uses}"),
            ));
        }
    }
    Ok(())
}

fn check_agent_policy(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let lease_path = root.join("agent/src/lease.rs");
    match read_optional(&lease_path)? {
        Some(text)
            if text
                .lines()
                .any(|line| line.trim() == "pub const MAX_CLOCK_SKEW_SECS: i64 = 30;") => {}
        Some(_) => findings.push(Finding::error(
            "clock-constant",
            "agent/src/lease.rs must define pub const MAX_CLOCK_SKEW_SECS: i64 = 30;",
        )),
        None => findings.push(Finding::error(
            "clock-constant",
            "agent/src/lease.rs is missing",
        )),
    }
    let mut agent_files = Vec::new();
    collect_rust_files(&root.join("agent"), &mut agent_files)?;
    for path in agent_files {
        let text = read_to_string(&path)?;
        if reads_process_environment(&text) {
            findings.push(Finding::error(
                "clock-constant",
                format!(
                    "{} reads process environment variables; clock skew must stay a code constant",
                    display_path(&path)
                ),
            ));
        } else if !is_agent_cli_entrypoint(&path) && reads_argv_or_env_module(&text) {
            findings.push(Finding::error(
                "clock-constant",
                format!(
                    "{} reads the environment; clock skew must stay a code constant",
                    display_path(&path)
                ),
            ));
        }
    }
    match read_optional(&root.join("agent/Cargo.toml"))? {
        Some(text) => {
            let default_off = text.lines().any(|line| line.trim() == "default = []");
            let telemetry_empty = text.lines().any(|line| line.trim() == "telemetry = []");
            if !default_off || !telemetry_empty {
                findings.push(Finding::error(
                    "telemetry-feature",
                    "agent telemetry must be a non-default feature with no crates",
                ));
            }
        }
        None => findings.push(Finding::error(
            "telemetry-feature",
            "agent/Cargo.toml is missing",
        )),
    }
    Ok(())
}

fn check_bridges(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    match read_optional(&root.join("bridges.yaml"))? {
        Some(text) => {
            if let Err(error) = load_bridges_yaml(&text) {
                findings.push(Finding::error("bridges", error.to_string()));
            }
        }
        None => findings.push(Finding::error("bridges", "bridges.yaml is missing")),
    }
    Ok(())
}

fn check_adr(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let path = root.join("docs/adr/0001-architecture.md");
    let Some(text) = read_optional(&path)? else {
        findings.push(Finding::error(
            "adr",
            "docs/adr/0001-architecture.md is missing",
        ));
        return Ok(());
    };
    for needle in [
        "proto/",
        "agent/",
        "relay/",
        "server/",
        "guardian/",
        "MAX_CLOCK_SKEW_SECS = 30",
        "IdentityProvider",
    ] {
        if !text.contains(needle) {
            findings.push(Finding::error(
                "adr",
                format!("ADR-001 is missing `{needle}`"),
            ));
        }
    }
    Ok(())
}

fn check_schema_snapshot(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let path = root.join("proto/schema.snapshot");
    match read_optional(&path)? {
        Some(text) if text == enki_proto::wire_schema_manifest() => {}
        Some(_) => findings.push(Finding::error(
            "schema-snapshot",
            "proto/schema.snapshot does not match the wire schema manifest",
        )),
        None => findings.push(Finding::error(
            "schema-snapshot",
            "proto/schema.snapshot is missing",
        )),
    }
    Ok(())
}

fn check_relay_opacity(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let mut files = Vec::new();
    collect_rust_files(&root.join("relay"), &mut files)?;
    for path in files {
        let text = read_to_string(&path)?;
        if text.contains("control_plane_bytes") {
            findings.push(Finding::error(
                "relay-opacity",
                format!(
                    "{} reads frame payload bytes; the relay must not inspect frames",
                    display_path(&path)
                ),
            ));
        }
    }
    Ok(())
}

/// `env::var` is also a prefix of `env::vars`, so one substring covers both.
fn reads_process_environment(text: &str) -> bool {
    text.contains("env::var")
}

fn reads_argv_or_env_module(text: &str) -> bool {
    text.contains("std::env") || text.contains("env::args")
}

/// `agent/src/main.rs` may read argv. It still may not read environment variables.
fn is_agent_cli_entrypoint(path: &Path) -> bool {
    let names: Vec<&str> = path
        .components()
        .filter_map(|component| component.as_os_str().to_str())
        .collect();
    names.len() >= 3
        && names[names.len() - 1] == "main.rs"
        && names[names.len() - 2] == "src"
        && names[names.len() - 3] == "agent"
}

fn check_key_hierarchy(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let path = root.join("docs/security/key-hierarchy-and-revocation.md");
    let Some(text) = read_optional(&path)? else {
        findings.push(Finding::error(
            "key-hierarchy",
            "docs/security/key-hierarchy-and-revocation.md is missing",
        ));
        return Ok(());
    };
    for needle in [
        "offline threshold",
        "recording key",
        "lease signing",
        "device enrollment",
        "mTLS",
        "cosign",
        "SBOM",
        "re-enroll",
        "overlap",
        "revocation",
    ] {
        if !text.contains(needle) {
            findings.push(Finding::error(
                "key-hierarchy",
                format!("docs/security/key-hierarchy-and-revocation.md is missing `{needle}`"),
            ));
        }
    }
    Ok(())
}

fn workspace_members(text: &str) -> Option<Vec<String>> {
    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with("members"))?;
    let start = line.find('[')?;
    let end = line.find(']')?;
    let members = line[start + 1..end]
        .split(',')
        .map(|part| part.trim().trim_matches('"').to_string())
        .filter(|part| !part.is_empty())
        .collect();
    Some(members)
}

fn dependency_names(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_deps = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(section) = section_name(trimmed) {
            in_deps = matches!(
                section,
                "dependencies"
                    | "dev-dependencies"
                    | "build-dependencies"
                    | "workspace.dependencies"
            );
            continue;
        }
        if !in_deps || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, _)) = trimmed.split_once('=') else {
            continue;
        };
        let mut key = key.trim().trim_matches('"').to_string();
        if let Some(stripped) = key.strip_suffix(".workspace") {
            key = stripped.to_string();
        }
        if !key.is_empty() {
            names.push(key);
        }
    }
    names
}

fn lock_package_names(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("name = ")?;
            Some(rest.trim_matches('"').to_string())
        })
        .collect()
}

fn section_name(line: &str) -> Option<&str> {
    line.strip_prefix('[')?.strip_suffix(']')
}

fn is_forbidden(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("rustdesk")
        || name.contains("meshcentral")
        || name.contains("agpl")
        || name == "gpl"
        || name.starts_with("gpl-")
}

fn tls_bypass_snippets() -> [&'static str; 6] {
    [
        concat!("danger_accept_", "invalid_certs"),
        concat!("danger_accept_", "invalid_hostnames"),
        concat!("accept_invalid_", "certs"),
        concat!("insecure_skip_", "verify"),
        concat!("NoCertificate", "Verification"),
        concat!("with_no_client_", "auth"),
    ]
}

fn forbidden_network_snippets() -> [&'static str; 2] {
    [concat!("Udp", "Socket"), concat!("req", "west")]
}

fn uses_sockets(text: &str) -> bool {
    text.contains(concat!("tokio::", "net"))
        || text.contains(concat!("Tcp", "Listener"))
        || text.contains(concat!("Tcp", "Stream"))
        || text.contains(concat!("std::", "net"))
}

fn loopback_only(text: &str) -> bool {
    let loopback = concat!("127.0.0.", "1");
    if !text.contains(loopback) {
        return false;
    }
    if text.contains(concat!("0.0.0.", "0")) || text.contains(concat!("Ipv4Addr::", "UNSPECIFIED"))
    {
        return false;
    }
    if text.contains(concat!("lookup_", "host")) || text.contains(concat!("to_socket_", "addrs")) {
        return false;
    }
    ipv4_literals(text)
        .into_iter()
        .all(|address| address == loopback)
}

fn ipv4_literals(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() {
            let start = index;
            while index < bytes.len() && (bytes[index].is_ascii_digit() || bytes[index] == b'.') {
                index += 1;
            }
            let token = &text[start..index];
            if is_ipv4(token) {
                found.push(token.to_string());
            }
        } else {
            index += 1;
        }
    }
    found
}

fn is_ipv4(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && part.parse::<u16>().ok().is_some_and(|value| value <= 255)
        })
}

fn collect_rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), CheckError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir).map_err(|error| CheckError::Io {
        path: dir.to_path_buf(),
        message: error.to_string(),
    })? {
        entries.push(entry.map_err(|error| CheckError::Io {
            path: dir.to_path_buf(),
            message: error.to_string(),
        })?);
    }
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|name| name.to_str()) == Some("target") {
                continue;
            }
            collect_rust_files(&path, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn read_optional(path: &Path) -> Result<Option<String>, CheckError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(CheckError::Io {
            path: path.to_path_buf(),
            message: error.to_string(),
        }),
    }
}

fn read_to_string(path: &Path) -> Result<String, CheckError> {
    fs::read_to_string(path).map_err(|error| CheckError::Io {
        path: path.to_path_buf(),
        message: error.to_string(),
    })
}

fn display_path(path: &Path) -> String {
    path.display().to_string()
}
