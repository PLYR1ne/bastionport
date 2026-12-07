use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_enki-agent")
}

#[test]
fn help_and_version_use_brand_metadata() {
    let help = Command::new(bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).unwrap();
    assert!(
        bin().contains("enki-agent"),
        "the installed binary stays enki-agent"
    );
    assert!(stdout.contains("bastionport-agent"));
    assert!(stdout.contains("status"));
    assert!(stdout.contains("verify-lease"));
    assert!(stdout.contains("verify-tuf"));
    assert!(stdout.contains(enki_proto::DISPLAY_NAME));
    assert!(stdout.contains(enki_proto::HOMEPAGE_URL));

    let version = Command::new(bin()).arg("--version").output().unwrap();
    assert!(version.status.success());
    let stdout = String::from_utf8(version.stdout).unwrap();
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));
    assert!(stdout.contains(enki_proto::CLI_PREFIX));
    assert!(stdout.contains(enki_proto::CONFIG_DIR_NAME));
}

#[test]
fn status_reports_enrollment_only() {
    let output = Command::new(bin()).arg("status").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("state: enrollment-only"));
    assert!(stdout.contains("no lease"));
}
