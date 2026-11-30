//! Shared protocol types for the ENKI workspace (ADR-001).
//!
//! This crate is the clean-room contract used by the agent, relay, server, and
//! guardian. Device enrollment types are not part of [`IdentityProvider`].
//! User-facing names live in [`brand`]. The codename is not a trademark.
//!
//! [`transport`] is the only module that opens a socket. It dials and binds
//! `127.0.0.1` and requires mutual TLS with an explicit SPKI pin.

#![forbid(unsafe_code)]

pub mod brand;
pub mod bridges;
pub mod cli;
pub mod enrollment;
pub mod hex;
pub mod id;
pub mod identity;
pub mod lease;
pub mod recording;
pub mod relay;
pub mod schema;
pub mod sign;
pub mod transport;
pub mod update;

pub use brand::{
    brand_field_is_public_safe, is_path_segment, BrandMetadata, BRAND, CLI_PREFIX, CODENAME,
    CONFIG_DIR_NAME, DISPLAY_NAME, HOMEPAGE_URL, USER_AGENT_PREFIX,
};
pub use bridges::{
    load_bridges_yaml, parse_bridges_yaml, validate_bridges, BridgesDocument, BridgesError,
};
pub use cli::{parse_cli, CliError, CliRequest};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use enrollment::{EnrollmentClaims, SignedEnrollmentToken};
pub use hex::{decode_hex, decode_hex_array, encode_hex, HexError};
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
pub use schema::wire_schema_manifest;
pub use sign::{
    canonical_enrollment_bytes, canonical_lease_bytes, canonical_revocation_bytes, sign_enrollment,
    sign_lease, sign_revocation, verify_enrollment, verify_lease, verify_revocation, SignError,
    ENROLLMENT_DOMAIN, LEASE_DOMAIN, REVOCATION_DOMAIN,
};
pub use transport::{
    bind_loopback, bind_loopback_port, CertifiedIdentity, ClientPinSet, ClientStream, FrameKind,
    LoopbackAddr, LoopbackListener, MutualStream, ServerPin, SpkiPin, TransportError, WireFrame,
    FRAME_MAGIC, FRAME_VERSION, LOOPBACK_V4, MAX_FRAME_PAYLOAD,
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
