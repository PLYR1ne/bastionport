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
        Some("gates") => {
            let Some(path) = parsed.option("file") else {
                eprintln!(
                    "usage: {} gates --file <snapshot.json>",
                    BRAND.command_name("guardian")
                );
                return ExitCode::from(2);
            };
            match enki_guardian::evaluate_snapshot_file(std::path::Path::new(path)) {
                Ok(decision) => {
                    match decision.action {
                        enki_guardian::GateAction::Merge { method } => {
                            println!("decision: merge");
                            println!("merge_method: {}", method.as_api());
                        }
                        enki_guardian::GateAction::Wait => println!("decision: wait"),
                    }
                    if decision.quorum_met {
                        println!("quorum: met");
                    } else {
                        println!("quorum: unmet");
                    }
                    for reason in &decision.reasons {
                        println!("reason: {reason}");
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("{}: {error}", BRAND.command_name("guardian"));
                    ExitCode::from(1)
                }
            }
        }
        Some("council") => {
            let Some(path) = parsed.option("file") else {
                eprintln!(
                    "usage: {} council --file <sources.json>",
                    BRAND.command_name("guardian")
                );
                return ExitCode::from(2);
            };
            let text = match std::fs::read_to_string(path) {
                Ok(text) => text,
                Err(error) => {
                    eprintln!("{}: {error}", BRAND.command_name("guardian"));
                    return ExitCode::from(1);
                }
            };
            match enki_guardian::council_document(&text) {
                Ok(document) => {
                    print!("{document}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("{}: {error}", BRAND.command_name("guardian"));
                    ExitCode::from(1)
                }
            }
        }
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
  {command} gates --file <snapshot.json>
  {command} council --file <sources.json>

`gates` reports whether ADR-002 would merge. It prints `quorum: met` when two non-author passes exist for the head and no BLOCK is unresolved. It does not merge.
`council` attributes rostered reviews to an ADR-002 verdict document. It does not merge.
"
    )
}
