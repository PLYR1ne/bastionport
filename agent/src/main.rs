//! Device-agent binary.
//!
//! Commands are local. `status` reports the enrollment-only boot state.
//! `verify-lease` and `verify-tuf` read files the operator already has.
//! This process does not open a socket.

#![forbid(unsafe_code)]

use std::fs;
use std::process::ExitCode;

use enki_agent::{enrollment_only_report, verify_lease_document, verify_tuf_documents};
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
            BRAND.version_banner("agent", env!("CARGO_PKG_VERSION"))
        );
        return ExitCode::SUCCESS;
    }
    match parsed.command.as_deref() {
        Some("status") => {
            print!("{}", enrollment_only_report());
            ExitCode::SUCCESS
        }
        Some("verify-lease") => match parsed.option("file") {
            Some(path) => match fs::read_to_string(path) {
                Ok(text) => match verify_lease_document(&text) {
                    Ok(report) => {
                        print!("{report}");
                        ExitCode::SUCCESS
                    }
                    Err(error) => {
                        eprintln!("{error}");
                        ExitCode::from(1)
                    }
                },
                Err(error) => {
                    eprintln!("verify-lease: {error}");
                    ExitCode::from(1)
                }
            },
            None => {
                eprintln!("verify-lease needs --file");
                ExitCode::from(2)
            }
        },
        Some("verify-tuf") => match parsed.option("root") {
            Some(path) => match read_pair(path, parsed.option("targets")) {
                Ok((root, targets)) => match verify_tuf_documents(&root, targets.as_deref()) {
                    Ok(report) => {
                        print!("{report}");
                        ExitCode::SUCCESS
                    }
                    Err(error) => {
                        eprintln!("{error}");
                        ExitCode::from(1)
                    }
                },
                Err(error) => {
                    eprintln!("verify-tuf: {error}");
                    ExitCode::from(1)
                }
            },
            None => {
                eprintln!("verify-tuf needs --root");
                ExitCode::from(2)
            }
        },
        Some(command) => {
            eprintln!("unknown command {command}");
            ExitCode::from(2)
        }
        None => {
            let command = BRAND.command_name("agent");
            eprintln!("usage: {command} --help");
            ExitCode::from(2)
        }
    }
}

fn read_pair(
    root: &str,
    targets: Option<&str>,
) -> Result<(String, Option<String>), std::io::Error> {
    let root = fs::read_to_string(root)?;
    let targets = match targets {
        Some(path) => Some(fs::read_to_string(path)?),
        None => None,
    };
    Ok((root, targets))
}

fn help_text() -> String {
    let banner = BRAND.version_banner("agent", env!("CARGO_PKG_VERSION"));
    let command = BRAND.command_name("agent");
    format!(
        "\
{banner}
Local device agent. Screen and input stay unreachable until the agent is org-bound.
Lease checks are local. Clock skew is a code constant. This binary opens no socket.

Usage:
  {command} --help
  {command} --version
  {command} status
  {command} verify-lease --file <path>
  {command} verify-tuf --root <path> [--targets <path>]
"
    )
}
