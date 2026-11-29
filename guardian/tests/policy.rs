use enki_guardian::{capabilities_exclude_merge_sign_and_secrets, check_repository, CAPABILITIES};

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn repository_policy_check_is_clean() {
    let report = check_repository(&repo_root()).expect("read workspace");
    assert!(
        report.is_clean(),
        "guardian findings: {:?}",
        report.findings
    );
}

#[test]
fn guardian_capabilities_are_read_and_report_only() {
    assert!(capabilities_exclude_merge_sign_and_secrets());
    assert_eq!(CAPABILITIES, ["read", "report-on-branch-or-pr"]);
}
