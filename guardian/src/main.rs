//! Read-only repository check. This binary does not merge, sign, or read secrets.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use enki_guardian::check_repository;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut root = PathBuf::from(".");
    while let Some(arg) = args.next() {
        if arg == "--root" {
            let Some(path) = args.next() else {
                eprintln!("enki-guardian: --root needs a path");
                return ExitCode::from(2);
            };
            root = PathBuf::from(path);
        } else {
            eprintln!("enki-guardian: usage: enki-guardian --root <path>");
            return ExitCode::from(2);
        }
    }
    match check_repository(&root) {
        Ok(report) if report.is_clean() => {
            println!("guardian: clean");
            ExitCode::SUCCESS
        }
        Ok(report) => {
            for finding in &report.findings {
                eprintln!("{}: {}", finding.code, finding.message);
            }
            ExitCode::from(1)
        }
        Err(error) => {
            eprintln!("enki-guardian: {error}");
            ExitCode::from(1)
        }
    }
}
