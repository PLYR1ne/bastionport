//! Relay listen and per-org limit settings.
//!
//! The listen host is always [`enki_proto::LOOPBACK_V4`]. A file that names
//! another host is rejected. Missing material is fine for `check` and fatal
//! for `serve`, which requires mutual TLS.

use enki_proto::LOOPBACK_V4;

use crate::{LimitPolicy, RelayError};

/// Defaults used when the operator does not pass a config file.
pub const DEFAULT_LISTEN_PORT: u16 = 7443;
pub const DEFAULT_MAX_RENDEZVOUS: u32 = 32;
pub const DEFAULT_MAX_CONNECTIONS: u32 = 128;
pub const DEFAULT_WINDOW_SECS: i64 = 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelaySettings {
    pub listen_port: u16,
    pub max_rendezvous: u32,
    pub max_connections: u32,
    pub window_secs: i64,
    pub identity_cert: Option<String>,
    pub identity_key: Option<String>,
    pub client_pin: Option<String>,
}

impl RelaySettings {
    pub fn defaults() -> Self {
        Self {
            listen_port: DEFAULT_LISTEN_PORT,
            max_rendezvous: DEFAULT_MAX_RENDEZVOUS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            window_secs: DEFAULT_WINDOW_SECS,
            identity_cert: None,
            identity_key: None,
            client_pin: None,
        }
    }

    pub fn policy(&self) -> Result<LimitPolicy, RelayError> {
        LimitPolicy::new(self.max_rendezvous, self.max_connections, self.window_secs)
    }

    pub fn mtls_ready(&self) -> bool {
        self.identity_cert.is_some() && self.identity_key.is_some() && self.client_pin.is_some()
    }

    pub fn report(&self) -> Result<String, RelayError> {
        let policy = self.policy()?;
        Ok(format!(
            "\
listen: {LOOPBACK_V4}:{port}
max_rendezvous: {rendezvous}
max_connections: {connections}
window_secs: {window}
mtls: required
mtls_material: {material}
",
            port = self.listen_port,
            rendezvous = policy.max_rendezvous,
            connections = policy.max_connections,
            window = policy.window_secs,
            material = if self.mtls_ready() {
                "present"
            } else {
                "absent"
            },
        ))
    }
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ConfigError {
    #[error("malformed config line {line}")]
    Malformed { line: String },
    #[error("invalid {field}")]
    Invalid { field: &'static str },
    #[error("duplicate {field}")]
    Duplicate { field: String },
    #[error("listen host must be the loopback address")]
    ListenHost,
    #[error(transparent)]
    Policy(#[from] RelayError),
}

/// Parse a line-oriented config. Absent fields keep [`RelaySettings::defaults`].
pub fn parse_relay_config(text: &str) -> Result<RelaySettings, ConfigError> {
    let mut settings = RelaySettings::defaults();
    let mut seen = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(ConfigError::Malformed {
                line: line.to_string(),
            });
        };
        let key = key.trim();
        let value = value.trim();
        if !seen.iter().any(|existing| existing == key) {
            seen.push(key.to_string());
        } else {
            return Err(ConfigError::Duplicate {
                field: key.to_string(),
            });
        }
        match key {
            "listen_host" => {
                if value != LOOPBACK_V4 {
                    return Err(ConfigError::ListenHost);
                }
            }
            "listen_port" => {
                settings.listen_port = parse_u16(value, "listen_port")?;
            }
            "max_rendezvous" => {
                settings.max_rendezvous = parse_u32(value, "max_rendezvous")?;
            }
            "max_connections" => {
                settings.max_connections = parse_u32(value, "max_connections")?;
            }
            "window_secs" => {
                settings.window_secs = parse_i64(value, "window_secs")?;
            }
            "identity_cert" => settings.identity_cert = Some(value.to_string()),
            "identity_key" => settings.identity_key = Some(value.to_string()),
            "client_pin" => settings.client_pin = Some(value.to_string()),
            _ => {
                return Err(ConfigError::Malformed {
                    line: line.to_string(),
                });
            }
        }
    }
    settings.policy()?;
    Ok(settings)
}

fn parse_u16(value: &str, field: &'static str) -> Result<u16, ConfigError> {
    value.parse().map_err(|_| ConfigError::Invalid { field })
}

fn parse_u32(value: &str, field: &'static str) -> Result<u32, ConfigError> {
    value.parse().map_err(|_| ConfigError::Invalid { field })
}

fn parse_i64(value: &str, field: &'static str) -> Result<i64, ConfigError> {
    value.parse().map_err(|_| ConfigError::Invalid { field })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_a_positive_loopback_policy() {
        let settings = RelaySettings::defaults();
        let report = settings.report().unwrap();
        assert!(report.contains("listen: 127.0.0.1:7443"));
        assert!(report.contains("mtls: required"));
        assert!(report.contains("mtls_material: absent"));
    }

    #[test]
    fn a_non_loopback_host_is_rejected() {
        let error = parse_relay_config("listen_host: relay.example\n").unwrap_err();
        assert_eq!(error, ConfigError::ListenHost);
    }

    #[test]
    fn a_non_positive_window_is_rejected() {
        let error = parse_relay_config("window_secs: 0\n").unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Policy(RelayError::InvalidPolicy)
        ));
    }
}
