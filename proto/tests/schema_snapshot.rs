use std::path::Path;

#[test]
fn wire_schema_snapshot_matches_the_committed_manifest() {
    let actual = enki_proto::wire_schema_manifest();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("schema.snapshot");
    let expected = std::fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(
        actual, expected,
        "proto wire schema drifted; update proto/schema.snapshot only for an intentional change"
    );
}
