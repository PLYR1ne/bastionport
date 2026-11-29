//! Offline threshold signatures for TUF-style root and targets metadata.
//!
//! Humans sign both roles. A signature counts only when its Ed25519 key is in the
//! role's key set and the signature verifies. Keys outside that set are ignored so
//! a rotation can carry both the previous threshold and the new one in one list.
//! A bad signature from a key that is in the set fails closed. Canonical bytes sort
//! keys and target names, so the signed encoding does not depend on input order.

use ed25519_dalek::{Signature, Signer, Verifier};
use sha2::Digest;

use crate::{SigningKey, VerifyingKey};

pub const UPDATE_ROOT_DOMAIN: &str = "enki-tuf-root-v1";
pub const UPDATE_TARGETS_DOMAIN: &str = "enki-tuf-targets-v1";
pub const MAX_THRESHOLD_KEYS: usize = 16;
pub const MAX_SIGNATURES: usize = 32;
pub const MAX_TARGETS: usize = 64;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum UpdateSignError {
    #[error("update signature did not verify")]
    BadSignature,
    #[error("threshold was not met")]
    ThresholdNotMet,
    #[error("update metadata was invalid")]
    InvalidMetadata,
    #[error("duplicate update signature")]
    DuplicateSignature,
}

/// One Ed25519 signature over the canonical metadata bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdSignature {
    pub public_key: [u8; 32],
    pub signature: [u8; 64],
}

/// Root metadata. `overlap_floor` is the oldest pinned root version that may move
/// forward to `version`. A pin below that floor missed the rotation overlap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootMetadata {
    pub version: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub overlap_floor: u64,
    pub threshold: u16,
    pub keys: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRoot {
    pub root: RootMetadata,
    pub signatures: Vec<ThresholdSignature>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetEntry {
    pub name: String,
    pub length: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetsMetadata {
    pub version: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub root_version: u64,
    pub targets: Vec<TargetEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTargets {
    pub targets: TargetsMetadata,
    pub signatures: Vec<ThresholdSignature>,
}

pub fn sign_root(
    root: &RootMetadata,
    signers: &[SigningKey],
) -> Result<SignedRoot, UpdateSignError> {
    let message = root_signing_bytes(root)?;
    Ok(SignedRoot {
        root: root.clone(),
        signatures: sign_message(&message, signers),
    })
}

pub fn sign_targets(
    targets: &TargetsMetadata,
    signers: &[SigningKey],
) -> Result<SignedTargets, UpdateSignError> {
    let message = targets_signing_bytes(targets)?;
    Ok(SignedTargets {
        targets: targets.clone(),
        signatures: sign_message(&message, signers),
    })
}

pub fn root_signing_bytes(root: &RootMetadata) -> Result<Vec<u8>, UpdateSignError> {
    let (threshold, keys) = sorted_root_keys(root)?;
    let mut out = Vec::new();
    push_field(&mut out, UPDATE_ROOT_DOMAIN);
    push_field(&mut out, &root.version.to_string());
    push_field(&mut out, &root.issued_at.to_string());
    push_field(&mut out, &root.expires_at.to_string());
    push_field(&mut out, &root.overlap_floor.to_string());
    push_field(&mut out, &threshold.to_string());
    push_field(&mut out, &keys.len().to_string());
    for key in &keys {
        push_field(&mut out, &encode_hex(key));
    }
    Ok(out)
}

pub fn targets_signing_bytes(targets: &TargetsMetadata) -> Result<Vec<u8>, UpdateSignError> {
    let entries = sorted_targets(targets)?;
    let mut out = Vec::new();
    push_field(&mut out, UPDATE_TARGETS_DOMAIN);
    push_field(&mut out, &targets.version.to_string());
    push_field(&mut out, &targets.issued_at.to_string());
    push_field(&mut out, &targets.expires_at.to_string());
    push_field(&mut out, &targets.root_version.to_string());
    push_field(&mut out, &entries.len().to_string());
    for entry in &entries {
        push_field(&mut out, &entry.name);
        push_field(&mut out, &entry.length.to_string());
        push_field(&mut out, &encode_hex(&entry.sha256));
    }
    Ok(out)
}

/// Sorted unique root keys and the threshold, or [`UpdateSignError::InvalidMetadata`].
pub fn sorted_root_keys(root: &RootMetadata) -> Result<(u16, Vec<[u8; 32]>), UpdateSignError> {
    if root.version == 0 || root.overlap_floor == 0 || root.overlap_floor > root.version {
        return Err(UpdateSignError::InvalidMetadata);
    }
    if root.expires_at <= root.issued_at {
        return Err(UpdateSignError::InvalidMetadata);
    }
    let keys = sorted_unique_keys(&root.keys)?;
    if root.threshold == 0 || usize::from(root.threshold) > keys.len() {
        return Err(UpdateSignError::InvalidMetadata);
    }
    Ok((root.threshold, keys))
}

pub fn verify_threshold(
    message: &[u8],
    signatures: &[ThresholdSignature],
    keys: &[[u8; 32]],
    threshold: u16,
) -> Result<(), UpdateSignError> {
    if signatures.len() > MAX_SIGNATURES || threshold == 0 {
        return Err(UpdateSignError::InvalidMetadata);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut valid = 0u16;
    for signature in signatures {
        if !seen.insert(signature.public_key) {
            return Err(UpdateSignError::DuplicateSignature);
        }
        if !keys.iter().any(|key| *key == signature.public_key) {
            continue;
        }
        verify_ed25519(&signature.public_key, message, &signature.signature)?;
        valid = valid.saturating_add(1);
    }
    if valid < threshold {
        Err(UpdateSignError::ThresholdNotMet)
    } else {
        Ok(())
    }
}

pub fn target_digest(bytes: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(bytes).into()
}

pub fn target_matches(entry: &TargetEntry, bytes: &[u8]) -> bool {
    u64::try_from(bytes.len()).ok() == Some(entry.length) && target_digest(bytes) == entry.sha256
}

fn sorted_targets(targets: &TargetsMetadata) -> Result<Vec<TargetEntry>, UpdateSignError> {
    if targets.version == 0 || targets.root_version == 0 || targets.expires_at <= targets.issued_at
    {
        return Err(UpdateSignError::InvalidMetadata);
    }
    if targets.targets.len() > MAX_TARGETS {
        return Err(UpdateSignError::InvalidMetadata);
    }
    let mut entries = targets.targets.clone();
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    if entries.windows(2).any(|pair| pair[0].name == pair[1].name) {
        return Err(UpdateSignError::InvalidMetadata);
    }
    for entry in &entries {
        if !valid_target_name(&entry.name) {
            return Err(UpdateSignError::InvalidMetadata);
        }
    }
    Ok(entries)
}

fn sorted_unique_keys(keys: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, UpdateSignError> {
    if keys.is_empty() || keys.len() > MAX_THRESHOLD_KEYS {
        return Err(UpdateSignError::InvalidMetadata);
    }
    let mut sorted = keys.to_vec();
    sorted.sort();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(UpdateSignError::InvalidMetadata);
    }
    for key in &sorted {
        VerifyingKey::from_bytes(key).map_err(|_| UpdateSignError::InvalidMetadata)?;
    }
    Ok(sorted)
}

fn sign_message(message: &[u8], signers: &[SigningKey]) -> Vec<ThresholdSignature> {
    let mut signatures: Vec<_> = signers
        .iter()
        .map(|key| ThresholdSignature {
            public_key: key.verifying_key().to_bytes(),
            signature: key.sign(message).to_bytes(),
        })
        .collect();
    signatures.sort_by(|left, right| left.public_key.cmp(&right.public_key));
    signatures.dedup_by(|left, right| left.public_key == right.public_key);
    signatures
}

fn verify_ed25519(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), UpdateSignError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| UpdateSignError::BadSignature)?;
    let signature = Signature::from_slice(signature).map_err(|_| UpdateSignError::BadSignature)?;
    key.verify(message, &signature)
        .map_err(|_| UpdateSignError::BadSignature)
}

fn valid_target_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn push_field(out: &mut Vec<u8>, field: &str) {
    debug_assert!(
        !field.as_bytes().contains(&b'\n'),
        "canonical field contained a newline"
    );
    out.extend_from_slice(field.as_bytes());
    out.push(b'\n');
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(seeds: &[u8]) -> (Vec<SigningKey>, Vec<[u8; 32]>) {
        let signing: Vec<_> = seeds
            .iter()
            .map(|seed| SigningKey::from_bytes(&[*seed; 32]))
            .collect();
        let public: Vec<_> = signing
            .iter()
            .map(|key| key.verifying_key().to_bytes())
            .collect();
        (signing, public)
    }

    fn root(version: u64, overlap_floor: u64, public: Vec<[u8; 32]>) -> RootMetadata {
        RootMetadata {
            version,
            issued_at: 1_000,
            expires_at: 5_000,
            overlap_floor,
            threshold: 2,
            keys: public,
        }
    }

    #[test]
    fn two_of_three_verifies_and_one_of_three_does_not() {
        let (signing, public) = keys(&[41, 42, 43]);
        let metadata = root(1, 1, public.clone());
        let signed = sign_root(&metadata, &signing[..2]).unwrap();
        let message = root_signing_bytes(&signed.root).unwrap();
        assert!(verify_threshold(&message, &signed.signatures, &public, 2).is_ok());

        let single = sign_root(&metadata, &signing[..1]).unwrap();
        let message = root_signing_bytes(&single.root).unwrap();
        assert_eq!(
            verify_threshold(&message, &single.signatures, &public, 2),
            Err(UpdateSignError::ThresholdNotMet)
        );
    }

    #[test]
    fn a_tampered_signature_or_duplicate_key_fails_closed() {
        let (signing, public) = keys(&[41, 42, 43]);
        let metadata = root(1, 1, public.clone());
        let mut signed = sign_root(&metadata, &signing).unwrap();
        signed.signatures[0].signature[0] ^= 0xff;
        let message = root_signing_bytes(&signed.root).unwrap();
        assert_eq!(
            verify_threshold(&message, &signed.signatures, &public, 2),
            Err(UpdateSignError::BadSignature)
        );

        let mut duplicated = sign_root(&metadata, &signing[..2]).unwrap();
        duplicated.signatures.push(duplicated.signatures[0].clone());
        assert_eq!(
            verify_threshold(&message, &duplicated.signatures, &public, 2),
            Err(UpdateSignError::DuplicateSignature)
        );
    }

    #[test]
    fn key_order_does_not_change_the_signed_bytes() {
        let (signing, public) = keys(&[41, 42, 43]);
        let forward = root(2, 1, public.clone());
        let mut reversed = public;
        reversed.reverse();
        let backward = root(2, 1, reversed);
        assert_eq!(
            root_signing_bytes(&forward).unwrap(),
            root_signing_bytes(&backward).unwrap()
        );
        let signed = sign_root(&backward, &signing[..2]).unwrap();
        let message = root_signing_bytes(&forward).unwrap();
        assert!(verify_threshold(&message, &signed.signatures, &forward.keys, 2).is_ok());
    }

    #[test]
    fn a_root_signature_does_not_verify_as_targets() {
        let (signing, public) = keys(&[51, 52, 53]);
        let metadata = root(1, 1, public.clone());
        let signed = sign_root(&metadata, &signing[..2]).unwrap();
        let targets = TargetsMetadata {
            version: 1,
            issued_at: metadata.issued_at,
            expires_at: metadata.expires_at,
            root_version: 1,
            targets: vec![TargetEntry {
                name: "agent".to_string(),
                length: 1,
                sha256: [1u8; 32],
            }],
        };
        let message = targets_signing_bytes(&targets).unwrap();
        assert_eq!(
            verify_threshold(&message, &signed.signatures, &public, 2),
            Err(UpdateSignError::BadSignature)
        );
    }

    #[test]
    fn target_bytes_match_only_their_digest() {
        let bytes = b"enki-agent-update";
        let entry = TargetEntry {
            name: "agent".to_string(),
            length: bytes.len() as u64,
            sha256: target_digest(bytes),
        };
        assert!(target_matches(&entry, bytes));
        let mut flipped = *bytes;
        flipped[0] ^= 0xff;
        assert!(!target_matches(&entry, &flipped));
    }
}
