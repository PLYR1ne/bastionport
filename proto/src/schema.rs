//! Canonical description of the wire schema.
//!
//! [`wire_schema_manifest`] is compared with `proto/schema.snapshot` in CI.
//! A change to domain separators, field order, or the frame layout changes the
//! manifest, including the SHA-256 of the canonical bytes.

use sha2::{Digest, Sha256};

use crate::sign::{
    canonical_enrollment_bytes, canonical_lease_bytes, canonical_revocation_bytes,
    ENROLLMENT_DOMAIN, LEASE_DOMAIN, REVOCATION_DOMAIN,
};
use crate::transport::{FrameKind, WireFrame, FRAME_MAGIC, FRAME_VERSION, MAX_FRAME_PAYLOAD};
use crate::update::{UPDATE_ROOT_DOMAIN, UPDATE_TARGETS_DOMAIN};
use crate::{
    Capability, DeviceId, EnrollmentClaims, Lease, LeaseId, OpaquePayload, OrgId, RendezvousId,
    RevocationNotice, Scope, Tier, TokenId, PROTO_SCHEMA_REVISION,
};

/// Stable text form of the shared wire schema.
pub fn wire_schema_manifest() -> String {
    let lease_digest = digest(&canonical_lease_bytes(&sample_lease()));
    let enrollment_digest = digest(&canonical_enrollment_bytes(&sample_enrollment()));
    let revocation_digest = digest(&canonical_revocation_bytes(&sample_revocation()));
    let frame_digest = digest(&sample_frame().encode().expect("sample frame"));
    format!(
        "\
revision {PROTO_SCHEMA_REVISION}
lease-domain {LEASE_DOMAIN}
lease-fields org_id,lease_id,device_id,tier,scope,generation,issued_at,expires_at
lease-sha256 {lease_digest}
enrollment-domain {ENROLLMENT_DOMAIN}
enrollment-fields token_id,org_id,device_id,device_public_key,generation,issued_at,expires_at
enrollment-sha256 {enrollment_digest}
revocation-domain {REVOCATION_DOMAIN}
revocation-fields org_id,device_id,through_generation,issued_at
revocation-sha256 {revocation_digest}
update-root-domain {UPDATE_ROOT_DOMAIN}
update-targets-domain {UPDATE_TARGETS_DOMAIN}
frame-magic {magic}
frame-version {FRAME_VERSION}
frame-prefix u32be
frame-fields magic,version,kind,org_id,session_id,source,destination,payload_len,payload
frame-kinds data={data},ack={ack},denied={denied}
frame-sha256 {frame_digest}
max-frame-payload {MAX_FRAME_PAYLOAD}
",
        magic = std::str::from_utf8(FRAME_MAGIC).expect("frame magic"),
        data = FrameKind::Data as u8,
        ack = FrameKind::Ack as u8,
        denied = FrameKind::Denied as u8,
    )
}

fn digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hash = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in hash {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn sample_lease() -> Lease {
    Lease {
        org_id: OrgId::new("acme").expect("org"),
        lease_id: LeaseId::new("lease-1").expect("lease"),
        device_id: DeviceId::new("device-1").expect("device"),
        tier: Tier::T1,
        scope: Scope::new([Capability::Screen]),
        generation: 1,
        issued_at: 10,
        expires_at: 20,
    }
}

fn sample_enrollment() -> EnrollmentClaims {
    EnrollmentClaims {
        token_id: TokenId::new("enr-1").expect("token"),
        org_id: OrgId::new("acme").expect("org"),
        device_id: DeviceId::new("device-1").expect("device"),
        device_public_key: [7u8; 32],
        generation: 1,
        issued_at: 10,
        expires_at: 20,
    }
}

fn sample_revocation() -> RevocationNotice {
    RevocationNotice {
        org_id: OrgId::new("acme").expect("org"),
        device_id: DeviceId::new("device-1").expect("device"),
        through_generation: 4,
        issued_at: 30,
    }
}

fn sample_frame() -> WireFrame {
    WireFrame {
        kind: FrameKind::Data,
        metadata: crate::RoutingMetadata {
            org_id: OrgId::new("acme").expect("org"),
            session_id: RendezvousId::new("sess-1").expect("session"),
            source: DeviceId::new("src-1").expect("source"),
            destination: DeviceId::new("dst-1").expect("destination"),
        },
        payload: OpaquePayload::new(b"schema".to_vec()),
    }
}
