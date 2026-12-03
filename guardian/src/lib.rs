//! Read-only policy check (ADR-001, ADR-002).
//!
//! Guardian reports on a branch or pull request. It does not merge, sign, read
//! secrets, or push. Those powers are absent from this crate on purpose; repository
//! RBAC is what enforces the boundary. `gates` evaluates an automerge snapshot and
//! does not call the forge.

#![forbid(unsafe_code)]

mod check;
mod council;
mod gates;

pub use check::{check_repository, CheckError, Finding, PolicyReport, Severity};
pub use council::council_document;
pub use gates::{
    evaluate_snapshot_file, evaluate_snapshot_str, GateAction, GateDecision, GateError, MergeMethod,
};

/// Powers this crate is willing to exercise. Merge, signing, and secret access are absent.
pub const CAPABILITIES: &[&str] = &["read", "report-on-branch-or-pr"];

pub fn capabilities_exclude_merge_sign_and_secrets() -> bool {
    CAPABILITIES.iter().all(|capability| {
        let capability = capability.to_ascii_lowercase();
        !capability.contains("merge")
            && !capability.contains("sign")
            && !capability.contains("secret")
    })
}
