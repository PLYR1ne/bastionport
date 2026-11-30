//! Offline lease and TUF checks.
//!
//! The caller presents a local document. Nothing is fetched. `now` comes from
//! the document so the decision stays deterministic. Clock skew is
//! [`crate::MAX_CLOCK_SKEW_SECS`] and is not a field the document can set.

use enki_proto::{
    decode_hex_array, Capability, DeviceId, Lease, LeaseId, OrgId, RootMetadata, Scope,
    SignedLease, SignedRoot, SignedTargets, TargetEntry, TargetsMetadata, ThresholdSignature, Tier,
    VerifyingKey,
};

use crate::lease::{AccessMode, KeyPin, LeaseVerifier};
use crate::update::UpdateVerifier;
use crate::MAX_CLOCK_SKEW_SECS;

#[derive(Debug, PartialEq, Eq)]
pub struct OfflineError {
    message: String,
}

impl OfflineError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for OfflineError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// Verify one local lease document. Online mode accepts a first presentation.
/// The verifier still refuses expiry, a bad signature, and future issuance
/// beyond [`MAX_CLOCK_SKEW_SECS`].
pub fn verify_lease_document(text: &str) -> Result<String, OfflineError> {
    let fields = parse_fields(text)?;
    require_exact(
        &fields,
        &[
            "org_id",
            "lease_id",
            "device_id",
            "tier",
            "scope",
            "generation",
            "issued_at",
            "expires_at",
            "signature",
            "verifying_key",
            "now",
        ],
    )?;
    let org_id = OrgId::new(required(&fields, "org_id")?)
        .map_err(|_| OfflineError::new("invalid org_id"))?;
    let lease = Lease {
        org_id: org_id.clone(),
        lease_id: LeaseId::new(required(&fields, "lease_id")?)
            .map_err(|_| OfflineError::new("invalid lease_id"))?,
        device_id: DeviceId::new(required(&fields, "device_id")?)
            .map_err(|_| OfflineError::new("invalid device_id"))?,
        tier: parse_tier(required(&fields, "tier")?)?,
        scope: parse_scope(required(&fields, "scope")?)?,
        generation: parse_u64(required(&fields, "generation")?, "generation")?,
        issued_at: parse_i64(required(&fields, "issued_at")?, "issued_at")?,
        expires_at: parse_i64(required(&fields, "expires_at")?, "expires_at")?,
    };
    let signature: [u8; 64] = decode_hex_array(required(&fields, "signature")?)
        .map_err(|_| OfflineError::new("invalid signature"))?;
    let key_bytes: [u8; 32] = decode_hex_array(required(&fields, "verifying_key")?)
        .map_err(|_| OfflineError::new("invalid verifying_key"))?;
    let verifying_key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| OfflineError::new("invalid verifying_key"))?;
    let now = parse_i64(required(&fields, "now")?, "now")?;
    let signed = SignedLease { lease, signature };
    let mut verifier = LeaseVerifier::new(KeyPin {
        org_id,
        verifying_key,
    });
    let decision = verifier
        .evaluate(&signed, now, AccessMode::Online)
        .map_err(|reason| OfflineError::new(format!("lease denied: {reason:?}")))?;
    Ok(format!(
        "\
lease: ok
org_id: {org}
tier: {tier}
scope: {scope}
generation: {generation}
expires_at: {expires}
clock_skew_secs: {MAX_CLOCK_SKEW_SECS}
",
        org = signed.lease.org_id,
        tier = decision.tier,
        scope = decision.scope.canonical(),
        generation = decision.generation,
        expires = decision.expires_at,
    ))
}

/// Verify a local root document and, when present, a targets document.
pub fn verify_tuf_documents(
    root_text: &str,
    targets_text: Option<&str>,
) -> Result<String, OfflineError> {
    let mut verifier = pin_root(root_text)?;
    let root_version = verifier.pinned_version();
    let targets_line = if let Some(text) = targets_text {
        let metadata = verify_targets_document(&mut verifier, text)?;
        format!("targets: ok\ntargets_version: {}\n", metadata.version)
    } else {
        "targets: not-presented\n".to_string()
    };
    Ok(format!(
        "\
tuf-root: ok
root_version: {root_version}
{targets_line}"
    ))
}

fn pin_root(text: &str) -> Result<UpdateVerifier, OfflineError> {
    let (signed, now) = parse_root(text)?;
    UpdateVerifier::pin_initial(&signed, now)
        .map_err(|error| OfflineError::new(format!("tuf root denied: {error:?}")))
}

fn verify_targets_document(
    verifier: &mut UpdateVerifier,
    text: &str,
) -> Result<TargetsMetadata, OfflineError> {
    let (signed, now) = parse_targets(text)?;
    verifier
        .verify_targets(&signed, now)
        .map_err(|error| OfflineError::new(format!("tuf targets denied: {error:?}")))
}

fn parse_root(text: &str) -> Result<(SignedRoot, i64), OfflineError> {
    let parsed = parse_blocks(text)?;
    if !parsed.targets.is_empty() {
        return Err(OfflineError::new("root document cannot list targets"));
    }
    require_names(
        &parsed.fields,
        &[
            "version",
            "issued_at",
            "expires_at",
            "overlap_floor",
            "threshold",
            "now",
        ],
    )?;
    if parsed.keys.is_empty() || parsed.signatures.is_empty() {
        return Err(OfflineError::new("root document needs keys and signatures"));
    }
    let root = RootMetadata {
        version: parse_u64(field(&parsed.fields, "version")?, "version")?,
        issued_at: parse_i64(field(&parsed.fields, "issued_at")?, "issued_at")?,
        expires_at: parse_i64(field(&parsed.fields, "expires_at")?, "expires_at")?,
        overlap_floor: parse_u64(field(&parsed.fields, "overlap_floor")?, "overlap_floor")?,
        threshold: parse_u16(field(&parsed.fields, "threshold")?, "threshold")?,
        keys: parsed.keys,
    };
    let now = parse_i64(field(&parsed.fields, "now")?, "now")?;
    Ok((
        SignedRoot {
            root,
            signatures: parsed.signatures,
        },
        now,
    ))
}

fn parse_targets(text: &str) -> Result<(SignedTargets, i64), OfflineError> {
    let parsed = parse_blocks(text)?;
    if !parsed.keys.is_empty() {
        return Err(OfflineError::new("targets document cannot list root keys"));
    }
    require_names(
        &parsed.fields,
        &["version", "issued_at", "expires_at", "root_version", "now"],
    )?;
    if parsed.signatures.is_empty() {
        return Err(OfflineError::new("targets document needs signatures"));
    }
    let metadata = TargetsMetadata {
        version: parse_u64(field(&parsed.fields, "version")?, "version")?,
        issued_at: parse_i64(field(&parsed.fields, "issued_at")?, "issued_at")?,
        expires_at: parse_i64(field(&parsed.fields, "expires_at")?, "expires_at")?,
        root_version: parse_u64(field(&parsed.fields, "root_version")?, "root_version")?,
        targets: parsed.targets,
    };
    let now = parse_i64(field(&parsed.fields, "now")?, "now")?;
    Ok((
        SignedTargets {
            targets: metadata,
            signatures: parsed.signatures,
        },
        now,
    ))
}

struct FieldMap {
    singles: Vec<(String, String)>,
}

fn parse_fields(text: &str) -> Result<FieldMap, OfflineError> {
    let mut singles = Vec::new();
    for (key, value) in lines(text)? {
        if matches!(
            key.as_str(),
            "key" | "target" | "max_clock_skew" | "max_clock_skew_secs" | "skew"
        ) {
            return Err(OfflineError::new(format!("lease document rejects {key}")));
        }
        if singles.iter().any(|(existing, _)| existing == &key) {
            return Err(OfflineError::new(format!("duplicate {key}")));
        }
        singles.push((key, value));
    }
    Ok(FieldMap { singles })
}

struct ParsedBlocks {
    fields: FieldMap,
    keys: Vec<[u8; 32]>,
    signatures: Vec<ThresholdSignature>,
    targets: Vec<TargetEntry>,
}

fn parse_blocks(text: &str) -> Result<ParsedBlocks, OfflineError> {
    let mut singles = Vec::new();
    let mut keys = Vec::new();
    let mut signatures = Vec::new();
    let mut targets = Vec::new();
    for (key, value) in lines(text)? {
        match key.as_str() {
            "key" => {
                keys.push(decode_hex_array(&value).map_err(|_| OfflineError::new("invalid key"))?)
            }
            "signature" => signatures.push(parse_signature(&value)?),
            "target" => targets.push(parse_target(&value)?),
            "max_clock_skew" | "max_clock_skew_secs" | "skew" => {
                return Err(OfflineError::new(format!("document rejects {key}")));
            }
            _ => {
                if singles.iter().any(|(existing, _)| existing == &key) {
                    return Err(OfflineError::new(format!("duplicate {key}")));
                }
                singles.push((key, value));
            }
        }
    }
    Ok(ParsedBlocks {
        fields: FieldMap { singles },
        keys,
        signatures,
        targets,
    })
}

fn lines(text: &str) -> Result<Vec<(String, String)>, OfflineError> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(OfflineError::new(format!("malformed line {line}")));
        };
        let key = key.trim();
        if key.is_empty()
            || key
                .chars()
                .any(|character| !(character.is_ascii_lowercase() || character == '_'))
        {
            return Err(OfflineError::new(format!("invalid field {key}")));
        }
        out.push((key.to_string(), value.trim().to_string()));
    }
    Ok(out)
}

fn parse_signature(value: &str) -> Result<ThresholdSignature, OfflineError> {
    let Some((key, signature)) = value.split_once(':') else {
        return Err(OfflineError::new("signature must be key:signature"));
    };
    Ok(ThresholdSignature {
        public_key: decode_hex_array(key)
            .map_err(|_| OfflineError::new("invalid signature key"))?,
        signature: decode_hex_array(signature)
            .map_err(|_| OfflineError::new("invalid signature"))?,
    })
}

fn parse_target(value: &str) -> Result<TargetEntry, OfflineError> {
    let mut parts = value.split_whitespace();
    let name = parts
        .next()
        .ok_or_else(|| OfflineError::new("target needs a name"))?
        .to_string();
    let length = parse_u64(
        parts
            .next()
            .ok_or_else(|| OfflineError::new("target needs a length"))?,
        "target length",
    )?;
    let sha256 = decode_hex_array(
        parts
            .next()
            .ok_or_else(|| OfflineError::new("target needs a digest"))?,
    )
    .map_err(|_| OfflineError::new("invalid target digest"))?;
    if parts.next().is_some() {
        return Err(OfflineError::new("target has trailing fields"));
    }
    Ok(TargetEntry {
        name,
        length,
        sha256,
    })
}

fn require_exact(fields: &FieldMap, names: &[&str]) -> Result<(), OfflineError> {
    require_names(fields, names)?;
    for (key, _) in &fields.singles {
        if !names.contains(&key.as_str()) {
            return Err(OfflineError::new(format!("unexpected field {key}")));
        }
    }
    Ok(())
}

fn require_names(fields: &FieldMap, names: &[&str]) -> Result<(), OfflineError> {
    for name in names {
        if !fields.singles.iter().any(|(key, _)| key == name) {
            return Err(OfflineError::new(format!("missing {name}")));
        }
    }
    Ok(())
}

fn required<'a>(fields: &'a FieldMap, name: &str) -> Result<&'a str, OfflineError> {
    field(fields, name)
}

fn field<'a>(fields: &'a FieldMap, name: &str) -> Result<&'a str, OfflineError> {
    fields
        .singles
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
        .ok_or_else(|| OfflineError::new(format!("missing {name}")))
}

fn parse_tier(value: &str) -> Result<Tier, OfflineError> {
    match value {
        "T0" => Ok(Tier::T0),
        "T1" => Ok(Tier::T1),
        "T2" => Ok(Tier::T2),
        "T3" => Ok(Tier::T3),
        _ => Err(OfflineError::new("invalid tier")),
    }
}

fn parse_scope(value: &str) -> Result<Scope, OfflineError> {
    if value.is_empty() {
        return Ok(Scope::empty());
    }
    let mut capabilities = Vec::new();
    for part in value.split(',') {
        match part {
            "screen" => capabilities.push(Capability::Screen),
            "input" => capabilities.push(Capability::Input),
            _ => return Err(OfflineError::new("invalid scope")),
        }
    }
    Ok(Scope::new(capabilities))
}

fn parse_u64(value: &str, name: &str) -> Result<u64, OfflineError> {
    value
        .parse()
        .map_err(|_| OfflineError::new(format!("invalid {name}")))
}

fn parse_u16(value: &str, name: &str) -> Result<u16, OfflineError> {
    value
        .parse()
        .map_err(|_| OfflineError::new(format!("invalid {name}")))
}

fn parse_i64(value: &str, name: &str) -> Result<i64, OfflineError> {
    value
        .parse()
        .map_err(|_| OfflineError::new(format!("invalid {name}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use enki_proto::{encode_hex, sign_lease, sign_root, sign_targets, SigningKey};

    fn lease_text(signature: [u8; 64], key: [u8; 32], now: i64) -> String {
        format!(
            "\
org_id: acme
lease_id: lease-1
device_id: device-1
tier: T1
scope: screen
generation: 1
issued_at: 10
expires_at: 100
signature: {signature}
verifying_key: {key}
now: {now}
",
            signature = encode_hex(&signature),
            key = encode_hex(&key),
        )
    }

    #[test]
    fn lease_document_verifies_offline_and_reports_the_clock_constant() {
        let key = SigningKey::from_bytes(&[4u8; 32]);
        let lease = Lease {
            org_id: OrgId::new("acme").unwrap(),
            lease_id: LeaseId::new("lease-1").unwrap(),
            device_id: DeviceId::new("device-1").unwrap(),
            tier: Tier::T1,
            scope: Scope::new([Capability::Screen]),
            generation: 1,
            issued_at: 10,
            expires_at: 100,
        };
        let signed = sign_lease(&key, &lease);
        let report = verify_lease_document(&lease_text(
            signed.signature,
            key.verifying_key().to_bytes(),
            15,
        ))
        .unwrap();
        assert!(report.contains("lease: ok"));
        assert!(report.contains("tier: T1"));
        assert!(report.contains("clock_skew_secs: 30"));
        let denied = verify_lease_document(&lease_text(
            signed.signature,
            key.verifying_key().to_bytes(),
            100,
        ))
        .unwrap_err();
        assert!(denied.to_string().contains("Expired"));
    }

    #[test]
    fn lease_document_rejects_a_skew_override() {
        let error = verify_lease_document("max_clock_skew_secs: 999\n").unwrap_err();
        assert!(error.to_string().contains("rejects"));
    }

    #[test]
    fn tuf_documents_verify_offline() {
        let key = SigningKey::from_bytes(&[8u8; 32]);
        let root = RootMetadata {
            version: 1,
            issued_at: 10,
            expires_at: 100,
            overlap_floor: 1,
            threshold: 1,
            keys: vec![key.verifying_key().to_bytes()],
        };
        let signed_root = sign_root(&root, &[key.clone()]).unwrap();
        let root_text = format!(
            "\
version: 1
issued_at: 10
expires_at: 100
overlap_floor: 1
threshold: 1
key: {public}
signature: {public}:{signature}
now: 20
",
            public = encode_hex(&signed_root.signatures[0].public_key),
            signature = encode_hex(&signed_root.signatures[0].signature),
        );
        let digest = [9u8; 32];
        let targets = TargetsMetadata {
            version: 1,
            issued_at: 10,
            expires_at: 100,
            root_version: 1,
            targets: vec![TargetEntry {
                name: "agent".to_string(),
                length: 4,
                sha256: digest,
            }],
        };
        let signed_targets = sign_targets(&targets, &[key]).unwrap();
        let targets_text = format!(
            "\
version: 1
issued_at: 10
expires_at: 100
root_version: 1
target: agent 4 {digest}
signature: {public}:{signature}
now: 20
",
            digest = encode_hex(&digest),
            public = encode_hex(&signed_targets.signatures[0].public_key),
            signature = encode_hex(&signed_targets.signatures[0].signature),
        );
        let report = verify_tuf_documents(&root_text, Some(&targets_text)).unwrap();
        assert!(report.contains("tuf-root: ok"));
        assert!(report.contains("root_version: 1"));
        assert!(report.contains("targets: ok"));
        assert!(report.contains("targets_version: 1"));
    }
}
