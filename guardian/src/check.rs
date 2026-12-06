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
    check_depot_ci(root, &mut findings)?;
    check_merge_settings(root, &mut findings)?;
    check_council_roster(root, &mut findings)?;
    check_secret_material(root, &mut findings)?;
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
        let gated = policy_engine_allows(&path, &text);
        for snippet in forbidden_network_snippets() {
            if text.contains(snippet) && !gated {
                findings.push(Finding::error(
                    "network",
                    format!(
                        "{} contains {snippet} outside the policy engine",
                        display_path(&path)
                    ),
                ));
            }
        }
        if uses_sockets(&text) && !loopback_only(&text) && !gated {
            findings.push(Finding::error(
                "network",
                format!(
                    "{} opens a socket outside the policy engine without binding and dialing 127.0.0.1 only",
                    display_path(&path)
                ),
            ));
        }
        for snippet in device_access_snippets() {
            if text.contains(snippet) && !gated {
                findings.push(Finding::error(
                    "device",
                    format!(
                        "{} wires a device ({snippet}) outside the policy engine",
                        display_path(&path)
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn check_ci(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let mut workflows = Vec::new();
    collect_files(
        &root.join(".depot/workflows"),
        &["yml", "yaml"],
        &mut workflows,
    )?;
    if workflows.is_empty() {
        findings.push(Finding::error(
            "ci",
            ".depot/workflows is missing a workflow",
        ));
        return Ok(());
    }
    let mut combined = String::new();
    for path in &workflows {
        let text = read_to_string(path)?;
        combined.push_str(&text);
        combined.push('\n');
        check_action_pins(&text, findings);
        ci_egress_findings(path, &text, findings);
    }
    for needle in [
        "cargo test --workspace",
        "cargo clippy --workspace --all-targets -- -D warnings",
        "cargo run -p guardian -- audit",
        "cargo build --locked --release -p enki-server --bin enki-server",
        "sha256sum",
        "id-token: write",
        "\n  test:\n",
        "\n  clippy:\n",
        "\n  guardian:\n",
        "\n  postgres-restart:\n",
        "\n  smoke-airgap:\n",
        "\n  provenance:\n",
        "\n  automerge_for_pr:\n",
        "\n  revert-main:\n",
        "bash scripts/origin-automerge.sh",
        "bash scripts/origin-automerge-sweep.sh",
        "*/30 * * * *",
        "bash scripts/origin-revert.sh",
        "runs-on: depot-ubuntu-latest",
        "image: postgres:16.6-bookworm",
        "timeout-minutes: 30",
        "bash scripts/provenance-materials.sh",
        "cosign sign-blob",
        "cosign attest-blob",
        "COSIGN_PRIVATE_KEY",
        "COSIGN_PASSWORD",
        "--signing-config deploy/cosign-signing-config.json",
    ] {
        if !combined.contains(needle) {
            findings.push(Finding::error(
                "ci",
                format!("CI workflows are missing `{needle}`"),
            ));
        }
    }
    if combined.contains("actions/attest-build-provenance")
        || combined.contains("attestations: write")
    {
        findings.push(Finding::error(
            "ci",
            "provenance must produce an in-job in-toto SLSA v1 statement and SBOM, not a GitHub attestation",
        ));
    }
    let provenance_script = root.join("scripts/provenance-materials.sh");
    match read_optional(&provenance_script)? {
        Some(text) => {
            for needle in [
                "https://slsa.dev/provenance/v1",
                "https://in-toto.io/Statement/v1",
                "sbom.spdx.json",
                "enki-server.provenance.json",
            ] {
                if !text.contains(needle) {
                    findings.push(Finding::error(
                        "ci",
                        format!("scripts/provenance-materials.sh is missing `{needle}`"),
                    ));
                }
            }
        }
        None => findings.push(Finding::error(
            "ci",
            "scripts/provenance-materials.sh is missing",
        )),
    }
    let mut scripts = Vec::new();
    collect_files(&root.join("scripts"), &["sh"], &mut scripts)?;
    if scripts.is_empty() {
        findings.push(Finding::error(
            "ci",
            "scripts/ is missing the automerge scripts",
        ));
        return Ok(());
    }
    let mut script_text = String::new();
    for path in &scripts {
        let text = read_to_string(path)?;
        script_text.push_str(&text);
        script_text.push('\n');
        ci_egress_findings(path, &text, findings);
    }
    for needle in [
        "https://api.cursor.com/v1/origin/repos/",
        "expectedHeadSha",
        "ORIGIN_APP_PRIVATE_KEY",
        "governance/AUTOMERGE_PAUSED",
        "governance/verdicts/pr-",
        "enki-automerge-revert:",
        "/merge",
        "\"alg\":\"EdDSA\"",
        "ED25519",
        "aud\":\"origin-apps\"",
        "unmerged-with-quorum:",
    ] {
        if !script_text.contains(needle) {
            findings.push(Finding::error(
                "ci",
                format!("automerge scripts are missing `{needle}`"),
            ));
        }
    }
    if script_text.contains("RS256") || script_text.contains("sha256 -sign") {
        findings.push(Finding::error(
            "ci",
            "automerge scripts must sign the Origin App JWT with Ed25519 (EdDSA), not RS256",
        ));
    }
    if script_text.contains("/auto_merge") {
        findings.push(Finding::error(
            "ci",
            "automerge scripts must call Merge Pull Request, not native auto-merge",
        ));
    }
    Ok(())
}

fn check_action_pins(text: &str, findings: &mut Vec<Finding>) {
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
        "sole ratifier under E8. Superseded in part by ADR-002.",
        "E12. Superseded in part by ADR-002.",
    ] {
        if !text.contains(needle) {
            findings.push(Finding::error(
                "adr",
                format!("ADR-001 is missing `{needle}`"),
            ));
        }
    }
    let adr2 = root.join("docs/adr/ADR-002-automated-governance.md");
    let Some(text) = read_optional(&adr2)? else {
        findings.push(Finding::error(
            "adr",
            "docs/adr/ADR-002-automated-governance.md is missing",
        ));
        return Ok(());
    };
    for needle in [
        "Status:** Proposed",
        "Supersedes ADR-001 E8 and E12",
        "no human click",
        "governance/AUTOMERGE_PAUSED",
        "governance/verdicts/pr-",
        "PASS WITH NOTES",
        "mTLS",
        "kill switch",
        "canary",
        "egress",
        "ORIGIN_APP_PRIVATE_KEY",
        "compensating controls",
        "accepted risk",
        "POST /v1/origin/repos/{owner}/{repo}/pulls/{number}/merge",
    ] {
        if !text.contains(needle) {
            findings.push(Finding::error(
                "adr",
                format!("ADR-002 is missing `{needle}`"),
            ));
        }
    }
    Ok(())
}

fn check_depot_ci(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let path = root.join("docs/ci/depot.md");
    let Some(text) = read_optional(&path)? else {
        findings.push(Finding::error("ci", "docs/ci/depot.md is missing"));
        return Ok(());
    };
    for needle in [
        "app_01m8njn8ehebb884mdb3qb042d",
        "i_01m8njp8tne9wrsx39vbeq7zh6",
        "ORIGIN_APP_PRIVATE_KEY",
        "ORIGIN_APP_ID",
        "ORIGIN_INSTALLATION_ID",
        "When no rule matches",
        "Deny",
        "api.cursor.com",
        "origin.cursor.com",
        "postgres:16.6-bookworm",
        "depot-ubuntu-latest",
        ".depot/workflows/ci.yml",
    ] {
        if !text.contains(needle) {
            findings.push(Finding::error(
                "ci",
                format!("docs/ci/depot.md is missing `{needle}`"),
            ));
        }
    }
    Ok(())
}

fn check_merge_settings(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let path = root.join("governance/merge-settings.json");
    let Some(text) = read_optional(&path)? else {
        findings.push(Finding::error(
            "merge-settings",
            "governance/merge-settings.json is missing",
        ));
        return Ok(());
    };
    for needle in [
        "\"allow_merge_commit\": true",
        "\"allow_squash_merge\": true",
        "\"linear_history\": false",
    ] {
        if !text.contains(needle) {
            findings.push(Finding::error(
                "merge-settings",
                format!("governance/merge-settings.json is missing {needle}"),
            ));
        }
    }
    Ok(())
}

fn check_council_roster(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let path = root.join("governance/council.json");
    let Some(text) = read_optional(&path)? else {
        findings.push(Finding::error(
            "council",
            "governance/council.json is missing",
        ));
        return Ok(());
    };
    for needle in [
        "enki.council-roster/v1",
        "C0CNLR02Q0Y",
        "\"seat\": \"gemini\"",
        "\"seat\": \"claude\"",
        "\"seat\": \"chatgpt\"",
        "\"seat\": \"grok\"",
        "\"seat\": \"cursor\"",
        "council:gemini",
        "council:claude",
        "council:chatgpt",
        "council:grok",
        "council:cursor",
    ] {
        if !text.contains(needle) {
            findings.push(Finding::error(
                "council",
                format!("governance/council.json is missing `{needle}`"),
            ));
        }
    }
    Ok(())
}

fn check_secret_material(root: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let mut files = Vec::new();
    for member in EXPECTED_MEMBERS {
        collect_files(&root.join(member), &["rs", "toml"], &mut files)?;
    }
    collect_files(&root.join(".depot"), &["yml", "yaml"], &mut files)?;
    collect_files(&root.join(".github"), &["yml", "yaml"], &mut files)?;
    collect_files(&root.join("scripts"), &["sh"], &mut files)?;
    collect_files(&root.join("governance"), &["json"], &mut files)?;
    files.push(root.join("Cargo.toml"));
    for path in files {
        let Some(text) = read_optional(&path)? else {
            continue;
        };
        for needle in secret_markers() {
            if contains_secret_marker(&text, needle) {
                findings.push(Finding::error(
                    "secret",
                    format!("{} contains a secret marker", display_path(&path)),
                ));
            }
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

fn device_access_snippets() -> [&'static str; 6] {
    [
        concat!("/dev/", "input"),
        concat!("/dev/", "uinput"),
        concat!("Send", "Input"),
        concat!("CG", "Event"),
        concat!("CGDisplay", "Stream"),
        concat!("XTest", "Fake"),
    ]
}

fn secret_markers() -> [&'static str; 4] {
    [
        concat!("-----BE", "GIN "),
        concat!("oi", "t_"),
        concat!("gh", "p_"),
        concat!("github_", "pat_"),
    ]
}

/// A marker counts only when a private-key banner is present, or a token
/// prefix is followed by at least eight more token characters. A denylist that
/// names the prefix and then stops is not a committed secret.
fn contains_secret_marker(text: &str, marker: &str) -> bool {
    if marker.contains(' ') {
        return text.contains(marker);
    }
    let mut rest = text;
    while let Some(index) = rest.find(marker) {
        let after = &rest[index + marker.len()..];
        let token_len = after
            .chars()
            .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
            .count();
        if token_len >= 8 {
            return true;
        }
        rest = &rest[index + marker.len()..];
    }
    false
}

/// Production dials and real device backends are allowed only in a policy-engine
/// file that names every ADR-002 control. Loopback code stays outside that file.
fn policy_engine_allows(path: &Path, text: &str) -> bool {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let engine = normalized.ends_with("/agent/src/policy_engine.rs")
        || normalized.ends_with("/server/src/policy_engine.rs")
        || normalized.ends_with("/relay/src/policy_engine.rs");
    engine
        && [
            "lease",
            "pinned",
            "audit",
            "kill_switch",
            "egress",
            "mtls",
            "canary",
        ]
        .iter()
        .all(|needle| text.contains(needle))
}

const CI_EGRESS_HOSTS: &[&str] = &["api.cursor.com", "origin.cursor.com", "slack.com"];

/// Predicate and statement type URIs. They may appear in CI text. A fetch of
/// these hosts is still rejected by the curl/wget check below.
const CI_IDENTIFIER_HOSTS: &[&str] = &["slsa.dev", "in-toto.io"];

fn ci_egress_findings(path: &Path, text: &str, findings: &mut Vec<Finding>) {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("apt-get")
            || lower.contains("apt install")
            || lower.contains("pip install")
            || lower.contains("npm install")
            || lower.contains("pnpm ")
            || lower.contains("yarn add")
        {
            findings.push(Finding::error(
                "ci-egress",
                format!(
                    "{} has an ungated package install: {trimmed}",
                    display_path(path)
                ),
            ));
        }
        if lower.contains("image:")
            && (lower.contains("latest") || !lower.chars().any(|c| c.is_ascii_digit()))
        {
            findings.push(Finding::error(
                "ci-egress",
                format!(
                    "{} image is not version-pinned: {trimmed}",
                    display_path(path)
                ),
            ));
        }
        let hosts = https_hosts(trimmed);
        if hosts.iter().any(|host| {
            host == "http"
                || (!CI_EGRESS_HOSTS.contains(&host.as_str())
                    && !CI_IDENTIFIER_HOSTS.contains(&host.as_str()))
        }) {
            findings.push(Finding::error(
                "ci-egress",
                format!(
                    "{} dials a host outside the Origin allowlist: {trimmed}",
                    display_path(path)
                ),
            ));
        }
        let probe = lower.contains("command -v");
        if !probe
            && (lower.contains("curl ") || lower.contains("wget "))
            && !hosts
                .iter()
                .any(|host| CI_EGRESS_HOSTS.contains(&host.as_str()))
        {
            findings.push(Finding::error(
                "ci-egress",
                format!(
                    "{} fetches without an allowlisted URL: {trimmed}",
                    display_path(path)
                ),
            ));
        }
    }
}

fn https_hosts(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut hosts = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if line[index..].starts_with("https://") {
            index += "https://".len();
            let start = index;
            while index < bytes.len()
                && !matches!(
                    bytes[index],
                    b'/' | b' ' | b'"' | b'\'' | b'`' | b')' | b'}' | b','
                )
            {
                index += 1;
            }
            hosts.push(line[start..index].to_string());
        } else if line[index..].starts_with("http://") {
            hosts.push("http".to_string());
            index += "http://".len();
        } else {
            index += 1;
        }
    }
    hosts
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

fn collect_files(
    dir: &Path,
    extensions: &[&str],
    out: &mut Vec<PathBuf>,
) -> Result<(), CheckError> {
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
            collect_files(&path, extensions, out)?;
        } else if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| extensions.contains(&ext))
        {
            out.push(path);
        }
    }
    Ok(())
}

fn collect_rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), CheckError> {
    collect_files(dir, &["rs"], out)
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

#[cfg(test)]
mod policy_engine_tests {
    use super::*;

    #[test]
    fn policy_engine_file_with_controls_may_leave_loopback() {
        let path = Path::new("/repo/agent/src/policy_engine.rs");
        let text = "lease pinned audit kill_switch egress mtls canary";
        assert!(policy_engine_allows(path, text));
        assert!(!policy_engine_allows(
            Path::new("/repo/agent/src/session.rs"),
            text
        ));
        assert!(!policy_engine_allows(path, "lease only"));
    }

    #[test]
    fn ci_egress_allows_origin_and_rejects_other_hosts() {
        let mut findings = Vec::new();
        ci_egress_findings(
            Path::new("scripts/origin-automerge.sh"),
            "curl -fsS https://api.cursor.com/v1/origin/repos/acme/enki/pulls/1/merge\n",
            &mut findings,
        );
        assert!(findings.is_empty(), "{findings:?}");
        ci_egress_findings(
            Path::new("scripts/origin-automerge.sh"),
            "command -v curl >/dev/null\n",
            &mut findings,
        );
        assert!(findings.is_empty(), "{findings:?}");
        ci_egress_findings(
            Path::new("scripts/origin-automerge.sh"),
            "curl -fsS https://example.com/payload\n",
            &mut findings,
        );
        assert!(findings.iter().any(|finding| finding.code == "ci-egress"));
    }

    #[test]
    fn ci_egress_allows_predicate_type_uris_and_rejects_fetches() {
        let mut findings = Vec::new();
        ci_egress_findings(
            Path::new("scripts/provenance-materials.sh"),
            "\"predicateType\": \"https://slsa.dev/provenance/v1\"\n\"_type\": \"https://in-toto.io/Statement/v1\"\n",
            &mut findings,
        );
        assert!(findings.is_empty(), "{findings:?}");
        ci_egress_findings(
            Path::new("scripts/provenance-materials.sh"),
            "curl -fsS https://slsa.dev/provenance/v1\n",
            &mut findings,
        );
        assert!(findings.iter().any(|finding| finding.code == "ci-egress"));
    }
}
