use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_enki-server")
}

#[test]
fn help_and_version_use_brand_metadata() {
    let help = Command::new(bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).unwrap();
    assert!(stdout.contains("check"));
    assert!(stdout.contains("serve"));
    assert!(stdout.contains(enki_proto::DISPLAY_NAME));
    assert!(stdout.contains("127.0.0.1"));
    assert!(stdout.contains(enki_proto::HOMEPAGE_URL));

    let version = Command::new(bin()).arg("--version").output().unwrap();
    assert!(version.status.success());
    let stdout = String::from_utf8(version.stdout).unwrap();
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));
    assert!(stdout.contains(enki_proto::CONFIG_DIR_NAME));
}

#[test]
fn check_accepts_the_bundled_bridges_file() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let bridges = root.join("bridges.yaml");
    let output = Command::new(bin())
        .arg("check")
        .arg("--bridges")
        .arg(&bridges)
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("file_enabled: false"));
    assert!(stdout.contains("migrations: 3"));
}
