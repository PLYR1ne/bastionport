//! Argument splitting for the workspace binaries.
//!
//! This module does not read the process environment. Callers pass the already
//! collected argument list. The first item is the program name and is ignored.

use std::collections::BTreeMap;

/// Parsed argv, with the program name removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliRequest {
    pub help: bool,
    pub version: bool,
    pub command: Option<String>,
    pub options: BTreeMap<String, String>,
}

impl CliRequest {
    pub fn option(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum CliError {
    #[error("missing value for --{flag}")]
    MissingValue { flag: String },
    #[error("unknown argument {argument}")]
    Unknown { argument: String },
    #[error("duplicate --{flag}")]
    Duplicate { flag: String },
}

const VALUE_FLAGS: &[&str] = &[
    "file",
    "root",
    "targets",
    "config",
    "bridges",
    "port",
    "cert",
    "key",
    "client-pin",
    "lease-seed",
    "enrollment-seed",
    "postgres-dsn",
];

const SWITCHES: &[&str] = &["in-memory"];

/// Parse `args`, including the program name in position zero.
pub fn parse_cli<I, S>(args: I) -> Result<CliRequest, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut items = args.into_iter();
    let _program = items.next();
    let mut request = CliRequest {
        help: false,
        version: false,
        command: None,
        options: BTreeMap::new(),
    };
    let mut pending: Option<String> = None;
    for item in items {
        let item = item.as_ref();
        if let Some(flag) = pending.take() {
            insert_option(&mut request, flag, item.to_string())?;
            continue;
        }
        if item == "--help" || item == "-h" {
            request.help = true;
            continue;
        }
        if item == "--version" || item == "-V" {
            request.version = true;
            continue;
        }
        if let Some(flag) = item.strip_prefix("--") {
            if let Some((name, value)) = flag.split_once('=') {
                if !VALUE_FLAGS.contains(&name) {
                    return Err(CliError::Unknown {
                        argument: item.to_string(),
                    });
                }
                insert_option(&mut request, name.to_string(), value.to_string())?;
                continue;
            }
            if SWITCHES.contains(&flag) {
                insert_option(&mut request, flag.to_string(), "true".to_string())?;
                continue;
            }
            if VALUE_FLAGS.contains(&flag) {
                pending = Some(flag.to_string());
                continue;
            }
            return Err(CliError::Unknown {
                argument: item.to_string(),
            });
        }
        if item.starts_with('-') {
            return Err(CliError::Unknown {
                argument: item.to_string(),
            });
        }
        if request.command.is_some() {
            return Err(CliError::Unknown {
                argument: item.to_string(),
            });
        }
        request.command = Some(item.to_string());
    }
    if let Some(flag) = pending {
        return Err(CliError::MissingValue { flag });
    }
    Ok(request)
}

fn insert_option(request: &mut CliRequest, flag: String, value: String) -> Result<(), CliError> {
    if request.options.contains_key(&flag) {
        return Err(CliError::Duplicate { flag });
    }
    request.options.insert(flag, value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_help_version_and_valued_flags() {
        let request = parse_cli(["enki-agent", "--help"]).unwrap();
        assert!(request.help);
        let request = parse_cli(["enki-agent", "--version"]).unwrap();
        assert!(request.version);
        let request = parse_cli([
            "enki-agent",
            "verify-lease",
            "--file",
            "lease.txt",
            "--port=7443",
        ])
        .unwrap();
        assert_eq!(request.command.as_deref(), Some("verify-lease"));
        assert_eq!(request.option("file"), Some("lease.txt"));
        assert_eq!(request.option("port"), Some("7443"));
    }

    #[test]
    fn rejects_a_missing_flag_value() {
        let error = parse_cli(["relay", "serve", "--cert"]).unwrap_err();
        assert_eq!(
            error,
            CliError::MissingValue {
                flag: "cert".to_string()
            }
        );
    }
}
