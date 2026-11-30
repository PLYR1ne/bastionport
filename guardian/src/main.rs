//! Read-only repository check. This binary does not merge, sign, or read secrets.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use enki_guardian::check_repository;
use enki_proto::{parse_cli, BRAND};

fn main() -> ExitCode {
    let parsed = match parse_cli(std::env::args()) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    if parsed.help {
        print!("{}", help_text());
        return ExitCode::SUCCESS;
    }
    if parsed.version {
        print!(
            "{}",
            BRAND.version_banner("guardian", env!("CARGO_PKG_VERSION"))
        );
        return ExitCode::SUCCESS;
    }
    match parsed.command.as_deref() {
        Some("audit") => {
            let root = PathBuf::from(parsed.option("root").unwrap_or("."));
            match check_repository(&root) {
                Ok(report) if report.is_clean() => {
                    println!("{}: clean", BRAND.command_name("guardian"));
                    ExitCode::SUCCESS
                }
                Ok(report) => {
                    for finding in &report.findings {
                        eprintln!("{}: {}", finding.code, finding.message);
                    }
                    ExitCode::from(1)
                }
                Err(error) => {
                    eprintln!("{}: {error}", BRAND.command_name("guardian"));
                    ExitCode::from(1)
                }
            }
        }
        Some(command) => {
            eprintln!("unknown command {command}");
            ExitCode::from(2)
        }
        None => {
            let command = BRAND.command_name("guardian");
            eprintln!("usage: {command} audit [--root <path>]");
            ExitCode::from(2)
        }
    }
}

fn help_text() -> String {
    let banner = BRAND.version_banner("guardian", env!("CARGO_PKG_VERSION"));
    let command = BRAND.command_name("guardian");
    format!(
        "\
{banner}
Read-only workspace audit. Guardian does not merge, sign, or read secrets.

Usage:
  {command} --help
  {command} --version
  {command} audit [--root <path>]
"
    )
}
