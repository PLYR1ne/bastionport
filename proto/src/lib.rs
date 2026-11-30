//! Shared protocol types for the ENKI workspace (ADR-001).
//!
//! This crate is the clean-room contract used by the agent, relay, server, and
//! guardian. It does not open sockets. Device enrollment types are not part of
//! [`IdentityProvider`].

#![forbid(unsafe_code)]

pub mod bridges;
pub mod enrollment;
pub mod id;
pub mod identity;
pub mod lease;
pub mod recording;
pub mod relay;
pub mod sign;
pub mod update;

pub use bridges::{
    load_bridges_yaml, parse_bridges_yaml, validate_bridges, BridgesDocument, BridgesError,
};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use enrollment::{EnrollmentClaims, SignedEnrollmentToken};
pub use id::{AccountId, DeviceId, IdError, LeaseId, OrgId, RendezvousId, SessionId, TokenId};
pub use identity::{
    AuthenticatedSession, Credentials, IdentityError, IdentityProvider, OrgResolution,
};
pub use lease::{Capability, Lease, RevocationNotice, Scope, SignedLease, SignedRevocation, Tier};
pub use recording::{
    open_recording, seal_recording, OpenedRecording, RecordingChunk, RecordingError,
    RecordingHeader, RecordingPublicKey, RecordingSecretKey, SealedRecording,
    MAX_RECORDING_CHUNK_LEN,
};
pub use relay::{OpaquePayload, RelayEnvelope, RoutingMetadata};
pub use sign::{
    canonical_enrollment_bytes, canonical_lease_bytes, canonical_revocation_bytes, sign_enrollment,
    sign_lease, sign_revocation, verify_enrollment, verify_lease, verify_revocation, SignError,
    ENROLLMENT_DOMAIN, LEASE_DOMAIN, REVOCATION_DOMAIN,
};
pub use update::{
    root_signing_bytes, sign_root, sign_targets, sorted_root_keys, target_digest, target_matches,
    targets_signing_bytes, verify_threshold, RootMetadata, SignedRoot, SignedTargets, TargetEntry,
    TargetsMetadata, ThresholdSignature, UpdateSignError, MAX_SIGNATURES, MAX_TARGETS,
    MAX_THRESHOLD_KEYS, UPDATE_ROOT_DOMAIN, UPDATE_TARGETS_DOMAIN,
};

/// Revision of the shared protocol types.
///
/// Guardian treats a change to this constant, without a matching ADR, as schema drift.
pub const PROTO_SCHEMA_REVISION: &str = "1";

/// Schema identifier required of `bridges.yaml`.
pub const BRIDGES_SCHEMA: &str = "enki.bridges/v1";
