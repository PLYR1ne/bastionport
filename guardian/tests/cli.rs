use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_guardian")
}

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn help_and_version_use_brand_metadata() {
    let help = Command::new(bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).unwrap();
    assert!(stdout.contains("audit"));
    assert!(stdout.contains(enki_proto::DISPLAY_NAME));
    assert!(stdout.contains(enki_proto::HOMEPAGE_URL));
    assert!(stdout.contains("does not merge"));

    let version = Command::new(bin()).arg("--version").output().unwrap();
    assert!(version.status.success());
    let stdout = String::from_utf8(version.stdout).unwrap();
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));
    assert!(stdout.contains(enki_proto::CODENAME));
    assert!(stdout.contains("config_dir:"));
}

#[test]
fn audit_passes_on_this_workspace() {
    let output = Command::new(bin())
        .arg("audit")
        .arg("--root")
        .arg(repo_root())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("clean"));
}
