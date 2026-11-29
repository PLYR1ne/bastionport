//! Metadata-only relay envelopes.
//!
//! Routing metadata and the encrypted payload are separate values. The payload
//! type exposes length only. It has no decoder.

use std::fmt;

use crate::id::{DeviceId, OrgId, RendezvousId};

/// Routing metadata the relay is allowed to read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingMetadata {
    pub org_id: OrgId,
    pub session_id: RendezvousId,
    pub source: DeviceId,
    pub destination: DeviceId,
}

/// Opaque ciphertext. Debug output records the length and not the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct OpaquePayload {
    bytes: Vec<u8>,
}

impl OpaquePayload {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Bytes for a local control-plane handler.
    ///
    /// The relay crate must not call this. Relay code forwards [`Self::len`] only.
    pub fn control_plane_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for OpaquePayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaquePayload")
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// On-path envelope. Callers that forward must split [`Self::metadata`] from
/// [`Self::payload`] before a relay applies policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayEnvelope {
    pub metadata: RoutingMetadata,
    pub payload: OpaquePayload,
}
