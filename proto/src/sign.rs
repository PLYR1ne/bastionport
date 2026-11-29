//! Canonical bytes and Ed25519 primitives shared by the control plane and the agent.
//!
//! Each signed object uses a distinct domain string so a lease signature cannot be
//! replayed as an enrollment token or a revocation.

use ed25519_dalek::{Signature, Signer, Verifier};

use crate::enrollment::{EnrollmentClaims, SignedEnrollmentToken};
use crate::lease::{Lease, RevocationNotice, SignedLease, SignedRevocation};
use crate::SigningKey;
use crate::VerifyingKey;

pub const LEASE_DOMAIN: &str = "enki-lease-v1";
pub const ENROLLMENT_DOMAIN: &str = "enki-enrollment-v1";
pub const REVOCATION_DOMAIN: &str = "enki-revocation-v1";

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum SignError {
    #[error("signature did not verify")]
    BadSignature,
}

pub fn canonical_lease_bytes(lease: &Lease) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    push_field(&mut out, LEASE_DOMAIN);
    push_field(&mut out, lease.org_id.as_str());
    push_field(&mut out, lease.lease_id.as_str());
    push_field(&mut out, lease.device_id.as_str());
    push_field(&mut out, lease.tier.as_str());
    push_field(&mut out, &lease.scope.canonical());
    push_field(&mut out, &lease.generation.to_string());
    push_field(&mut out, &lease.issued_at.to_string());
    push_field(&mut out, &lease.expires_at.to_string());
    out
}

pub fn canonical_enrollment_bytes(claims: &EnrollmentClaims) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    push_field(&mut out, ENROLLMENT_DOMAIN);
    push_field(&mut out, claims.token_id.as_str());
    push_field(&mut out, claims.org_id.as_str());
    push_field(&mut out, claims.device_id.as_str());
    push_field(&mut out, &encode_hex(&claims.device_public_key));
    push_field(&mut out, &claims.generation.to_string());
    push_field(&mut out, &claims.issued_at.to_string());
    push_field(&mut out, &claims.expires_at.to_string());
    out
}

pub fn canonical_revocation_bytes(notice: &RevocationNotice) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    push_field(&mut out, REVOCATION_DOMAIN);
    push_field(&mut out, notice.org_id.as_str());
    push_field(&mut out, notice.device_id.as_str());
    push_field(&mut out, &notice.through_generation.to_string());
    push_field(&mut out, &notice.issued_at.to_string());
    out
}

pub fn sign_lease(key: &SigningKey, lease: &Lease) -> SignedLease {
    let signature = sign_bytes(key, &canonical_lease_bytes(lease));
    SignedLease {
        lease: lease.clone(),
        signature,
    }
}

pub fn verify_lease(key: &VerifyingKey, signed: &SignedLease) -> Result<(), SignError> {
    verify_bytes(
        key,
        &canonical_lease_bytes(&signed.lease),
        &signed.signature,
    )
}

pub fn sign_enrollment(key: &SigningKey, claims: &EnrollmentClaims) -> SignedEnrollmentToken {
    let signature = sign_bytes(key, &canonical_enrollment_bytes(claims));
    SignedEnrollmentToken {
        claims: claims.clone(),
        signature,
    }
}

pub fn verify_enrollment(
    key: &VerifyingKey,
    token: &SignedEnrollmentToken,
) -> Result<(), SignError> {
    verify_bytes(
        key,
        &canonical_enrollment_bytes(&token.claims),
        &token.signature,
    )
}

pub fn sign_revocation(key: &SigningKey, notice: &RevocationNotice) -> SignedRevocation {
    let signature = sign_bytes(key, &canonical_revocation_bytes(notice));
    SignedRevocation {
        notice: notice.clone(),
        signature,
    }
}

pub fn verify_revocation(key: &VerifyingKey, signed: &SignedRevocation) -> Result<(), SignError> {
    verify_bytes(
        key,
        &canonical_revocation_bytes(&signed.notice),
        &signed.signature,
    )
}

fn sign_bytes(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    key.sign(message).to_bytes()
}

fn verify_bytes(key: &VerifyingKey, message: &[u8], signature: &[u8; 64]) -> Result<(), SignError> {
    let signature = Signature::from_slice(signature).map_err(|_| SignError::BadSignature)?;
    key.verify(message, &signature)
        .map_err(|_| SignError::BadSignature)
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
    use crate::{
        Capability, DeviceId, EnrollmentClaims, LeaseId, OrgId, Scope, SignedEnrollmentToken, Tier,
        TokenId,
    };

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[4u8; 32])
    }

    fn sample_lease() -> Lease {
        Lease {
            org_id: OrgId::new("acme").unwrap(),
            lease_id: LeaseId::new("lease-1").unwrap(),
            device_id: DeviceId::new("device-1").unwrap(),
            tier: Tier::T1,
            scope: Scope::new([Capability::Screen]),
            generation: 1,
            issued_at: 10,
            expires_at: 20,
        }
    }

    #[test]
    fn lease_signature_round_trips_and_rejects_a_different_domain() {
        let key = key();
        let signed = sign_lease(&key, &sample_lease());
        assert!(verify_lease(&key.verifying_key(), &signed).is_ok());

        let mut tampered = signed.clone();
        tampered.signature[0] ^= 0xff;
        assert_eq!(
            verify_lease(&key.verifying_key(), &tampered),
            Err(SignError::BadSignature)
        );

        let claims = EnrollmentClaims {
            token_id: TokenId::new("enr-1").unwrap(),
            org_id: OrgId::new("acme").unwrap(),
            device_id: DeviceId::new("device-1").unwrap(),
            device_public_key: [9u8; 32],
            generation: 1,
            issued_at: 10,
            expires_at: 20,
        };
        let forged = SignedEnrollmentToken {
            claims,
            signature: signed.signature,
        };
        assert_eq!(
            verify_enrollment(&key.verifying_key(), &forged),
            Err(SignError::BadSignature)
        );
    }
}
