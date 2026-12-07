use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_enki-relay")
}

#[test]
fn help_version_and_check() {
    let help = Command::new(bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).unwrap();
    assert!(stdout.contains("check"));
    assert!(stdout.contains("serve"));
    assert!(stdout.contains(enki_proto::DISPLAY_NAME));
    assert!(stdout.contains("127.0.0.1"));

    let version = Command::new(bin()).arg("--version").output().unwrap();
    assert!(version.status.success());
    let stdout = String::from_utf8(version.stdout).unwrap();
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));
    assert!(stdout.contains(enki_proto::HOMEPAGE_URL));

    let check = Command::new(bin()).arg("check").output().unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let stdout = String::from_utf8(check.stdout).unwrap();
    assert!(stdout.contains("listen: 127.0.0.1:"));
    assert!(stdout.contains("max_rendezvous:"));
    assert!(stdout.contains("mtls: required"));
}
