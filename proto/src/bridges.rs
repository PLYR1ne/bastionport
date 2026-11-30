//! Parser and validator for `bridges.yaml` (schema `enki.bridges/v1`).
//!
//! A bridge stays inert unless the file gate is open, that bridge is enabled,
//! and every exit criterion on it is `met`. Opening either gate while a
//! criterion is anything other than `met` is a configuration error.

use serde::Deserialize;

use crate::BRIDGES_SCHEMA;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum BridgesError {
    #[error("bridges yaml could not be parsed: {0}")]
    Yaml(String),
    #[error("schema must be {expected}, found {found}")]
    Schema { expected: String, found: String },
    #[error("sovereign identity block is not the local system of record")]
    Sovereign,
    #[error("device enrollment must not route through the identity provider or a bridge")]
    EnrollmentRoute,
    #[error("duplicate bridge id {id}")]
    DuplicateBridge { id: String },
    #[error("bridge {id} is missing exit criteria")]
    MissingExitCriteria { id: String },
    #[error("duplicate exit criterion {criterion} on bridge {id}")]
    DuplicateCriterion { id: String, criterion: String },
    #[error("bridge {id} must assert identity only")]
    BridgeRole { id: String },
    #[error("bridge {id} must not be the system of record")]
    BridgeSystemOfRecord { id: String },
    #[error("bridge {id} must not own control-plane records")]
    BridgeOwnsRecords { id: String },
    #[error("bridge {id} has a committed client secret")]
    SecretCommitted { id: String },
    #[error("file_enabled is true but bridge {bridge} criterion {criterion} is {status}")]
    FileEnabledWithUnmet {
        bridge: String,
        criterion: String,
        status: String,
    },
    #[error("bridge {bridge} is enabled but criterion {criterion} is {status}")]
    BridgeEnabledWithUnmet {
        bridge: String,
        criterion: String,
        status: String,
    },
    #[error("file_enabled is true but no bridges are configured")]
    FileEnabledWithoutBridges,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BridgesDocument {
    pub schema: String,
    pub sovereign: SovereignIdentity,
    pub enrollment: EnrollmentDeclaration,
    pub file_enabled: bool,
    pub bridges: Vec<Bridge>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SovereignIdentity {
    pub provider: String,
    pub implementation: String,
    pub methods: Vec<String>,
    pub system_of_record: bool,
    pub bootstrap_only_implementation: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentDeclaration {
    pub mechanism: String,
    pub bound_to: String,
    pub routed_through_bridge: bool,
    pub routed_through_identity_provider: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Bridge {
    pub id: String,
    pub display_name: String,
    pub protocol: String,
    pub enabled: bool,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub realm: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret_ref: Option<String>,
    pub scopes: Vec<String>,
    pub claims: BridgeClaims,
    pub role: String,
    pub system_of_record: bool,
    pub owns: Vec<String>,
    pub exit_criteria: Vec<ExitCriterion>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BridgeClaims {
    pub subject: String,
    pub email: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExitCriterion {
    pub id: String,
    pub status: String,
    pub statement: String,
}

const REQUIRED_METHODS: &[&str] = &["authenticate", "resolve_org", "revoke"];

pub fn parse_bridges_yaml(text: &str) -> Result<BridgesDocument, BridgesError> {
    serde_yaml::from_str(text).map_err(|err| BridgesError::Yaml(err.to_string()))
}

pub fn load_bridges_yaml(text: &str) -> Result<BridgesDocument, BridgesError> {
    let document = parse_bridges_yaml(text)?;
    validate_bridges(&document)?;
    Ok(document)
}

pub fn validate_bridges(document: &BridgesDocument) -> Result<(), BridgesError> {
    if document.schema != BRIDGES_SCHEMA {
        return Err(BridgesError::Schema {
            expected: BRIDGES_SCHEMA.to_string(),
            found: document.schema.clone(),
        });
    }
    validate_sovereign(&document.sovereign)?;
    validate_enrollment(&document.enrollment)?;
    validate_bridge_set(&document.bridges)?;
    if document.file_enabled && document.bridges.is_empty() {
        return Err(BridgesError::FileEnabledWithoutBridges);
    }
    if document.file_enabled {
        for bridge in &document.bridges {
            ensure_criteria_met(bridge, Gate::File)?;
        }
    }
    for bridge in &document.bridges {
        if bridge.enabled {
            ensure_criteria_met(bridge, Gate::Bridge)?;
        }
    }
    Ok(())
}

fn validate_sovereign(sovereign: &SovereignIdentity) -> Result<(), BridgesError> {
    let methods_ok = sovereign.methods.len() == REQUIRED_METHODS.len()
        && REQUIRED_METHODS
            .iter()
            .all(|required| sovereign.methods.iter().any(|method| method == required));
    if sovereign.provider == "local-postgres"
        && sovereign.implementation == "IdentityProvider"
        && sovereign.system_of_record
        && sovereign.bootstrap_only_implementation
        && methods_ok
    {
        Ok(())
    } else {
        Err(BridgesError::Sovereign)
    }
}

fn validate_enrollment(enrollment: &EnrollmentDeclaration) -> Result<(), BridgesError> {
    if enrollment.mechanism == "org-bound-device-token"
        && enrollment.bound_to == "device-key"
        && !enrollment.routed_through_bridge
        && !enrollment.routed_through_identity_provider
    {
        Ok(())
    } else {
        Err(BridgesError::EnrollmentRoute)
    }
}

fn validate_bridge_set(bridges: &[Bridge]) -> Result<(), BridgesError> {
    let mut seen = std::collections::BTreeSet::new();
    for bridge in bridges {
        if !seen.insert(bridge.id.clone()) {
            return Err(BridgesError::DuplicateBridge {
                id: bridge.id.clone(),
            });
        }
        if bridge.protocol != "oidc" || bridge.role != "assert-identity-only" {
            return Err(BridgesError::BridgeRole {
                id: bridge.id.clone(),
            });
        }
        if bridge.system_of_record {
            return Err(BridgesError::BridgeSystemOfRecord {
                id: bridge.id.clone(),
            });
        }
        if !bridge.owns.is_empty() {
            return Err(BridgesError::BridgeOwnsRecords {
                id: bridge.id.clone(),
            });
        }
        if bridge.client_secret_ref.is_some() {
            return Err(BridgesError::SecretCommitted {
                id: bridge.id.clone(),
            });
        }
        if bridge.exit_criteria.is_empty() {
            return Err(BridgesError::MissingExitCriteria {
                id: bridge.id.clone(),
            });
        }
        let mut criteria = std::collections::BTreeSet::new();
        for criterion in &bridge.exit_criteria {
            if !criteria.insert(criterion.id.clone()) {
                return Err(BridgesError::DuplicateCriterion {
                    id: bridge.id.clone(),
                    criterion: criterion.id.clone(),
                });
            }
        }
    }
    Ok(())
}

enum Gate {
    File,
    Bridge,
}

fn ensure_criteria_met(bridge: &Bridge, gate: Gate) -> Result<(), BridgesError> {
    for criterion in &bridge.exit_criteria {
        if criterion.status == "met" {
            continue;
        }
        return Err(match gate {
            Gate::File => BridgesError::FileEnabledWithUnmet {
                bridge: bridge.id.clone(),
                criterion: criterion.id.clone(),
                status: criterion.status.clone(),
            },
            Gate::Bridge => BridgesError::BridgeEnabledWithUnmet {
                bridge: bridge.id.clone(),
                criterion: criterion.id.clone(),
                status: criterion.status.clone(),
            },
        });
    }
    Ok(())
}
