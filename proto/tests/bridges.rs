use enki_proto::{load_bridges_yaml, parse_bridges_yaml, validate_bridges, BridgesError};

fn repo_bridges() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../bridges.yaml");
    std::fs::read_to_string(path).expect("bridges.yaml")
}

#[test]
fn repo_bridges_yaml_is_accepted_while_disabled() {
    let document = load_bridges_yaml(&repo_bridges()).expect("default bridges.yaml");
    assert!(!document.file_enabled);
    assert!(document.bridges.iter().all(|bridge| !bridge.enabled));
    assert!(document
        .bridges
        .iter()
        .flat_map(|bridge| &bridge.exit_criteria)
        .all(|criterion| criterion.status == "unmet"));
    assert!(!document.enrollment.routed_through_identity_provider);
    assert!(!document.enrollment.routed_through_bridge);
    assert_eq!(
        document.sovereign.methods,
        ["authenticate", "resolve_org", "revoke"]
    );
}

#[test]
fn file_enabled_with_unmet_criterion_is_rejected() {
    let yaml = repo_bridges().replacen("file_enabled: false", "file_enabled: true", 1);
    let document = parse_bridges_yaml(&yaml).expect("parse");
    let error = validate_bridges(&document).expect_err("file gate");
    assert!(matches!(error, BridgesError::FileEnabledWithUnmet { .. }));
}

#[test]
fn bridge_enabled_with_unmet_criterion_is_rejected() {
    let yaml = repo_bridges().replacen("    enabled: false", "    enabled: true", 1);
    let document = parse_bridges_yaml(&yaml).expect("parse");
    let error = validate_bridges(&document).expect_err("bridge gate");
    assert!(matches!(error, BridgesError::BridgeEnabledWithUnmet { .. }));
}

#[test]
fn non_met_status_is_rejected_when_a_bridge_is_enabled() {
    let yaml = repo_bridges()
        .replacen("    enabled: false", "    enabled: true", 1)
        .replacen("status: unmet", "status: partial", 1);
    let document = parse_bridges_yaml(&yaml).expect("parse");
    let error = validate_bridges(&document).expect_err("partial status");
    match error {
        BridgesError::BridgeEnabledWithUnmet { status, .. } => assert_eq!(status, "partial"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn enabled_bridges_are_accepted_only_when_every_criterion_is_met() {
    let yaml = repo_bridges()
        .replace("status: unmet", "status: met")
        .replacen("file_enabled: false", "file_enabled: true", 1)
        .replace("    enabled: false", "    enabled: true");
    let document = load_bridges_yaml(&yaml).expect("all criteria met");
    assert!(document.file_enabled);
    assert!(document.bridges.iter().all(|bridge| bridge.enabled));
}

#[test]
fn enrollment_must_stay_off_the_identity_provider() {
    let yaml = repo_bridges().replacen(
        "routed_through_identity_provider: false",
        "routed_through_identity_provider: true",
        1,
    );
    let document = parse_bridges_yaml(&yaml).expect("parse");
    assert_eq!(
        validate_bridges(&document),
        Err(BridgesError::EnrollmentRoute)
    );
}
