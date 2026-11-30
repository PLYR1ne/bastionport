//! Rendezvous sessions. Payload bytes are not a field on the session record.

use std::collections::HashMap;

use enki_proto::{DeviceId, OpaquePayload, OrgId, RelayEnvelope, RendezvousId, RoutingMetadata};

use crate::limit::OrgRateLimiter;
use crate::RelayError;

/// Routing record retained after a rendezvous opens. There is no payload field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionMetadata {
    pub org_id: OrgId,
    pub session_id: RendezvousId,
    pub source: DeviceId,
    pub destination: DeviceId,
    pub opened_at: i64,
}

/// Permission to forward a frame the broker has not copied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardPermit {
    pub org_id: OrgId,
    pub session_id: RendezvousId,
}

/// In-memory rendezvous broker.
///
/// `forward_frame` checks the per-org connection limit before it increments the
/// forward counter or returns a permit. It never reads payload bytes.
#[derive(Debug)]
pub struct SessionBroker {
    limiter: OrgRateLimiter,
    sessions: HashMap<RendezvousId, SessionMetadata>,
    forwarded_frames: u64,
}

impl SessionBroker {
    pub fn new(limiter: OrgRateLimiter) -> Self {
        Self {
            limiter,
            sessions: HashMap::new(),
            forwarded_frames: 0,
        }
    }

    pub fn forwarded_frames(&self) -> u64 {
        self.forwarded_frames
    }

    /// Ciphertext retained by the broker. Always zero: payloads are not stored.
    pub fn stored_payload_bytes(&self) -> usize {
        0
    }

    pub fn session(&self, session_id: &RendezvousId) -> Option<&SessionMetadata> {
        self.sessions.get(session_id)
    }

    pub fn open_rendezvous(
        &mut self,
        metadata: &RoutingMetadata,
        now: i64,
    ) -> Result<SessionMetadata, RelayError> {
        self.limiter.admit_rendezvous(&metadata.org_id, now)?;
        if self.sessions.contains_key(&metadata.session_id) {
            return Err(RelayError::PeerMismatch);
        }
        let record = SessionMetadata {
            org_id: metadata.org_id.clone(),
            session_id: metadata.session_id.clone(),
            source: metadata.source.clone(),
            destination: metadata.destination.clone(),
            opened_at: now,
        };
        self.sessions
            .insert(metadata.session_id.clone(), record.clone());
        Ok(record)
    }

    pub fn forward_frame(
        &mut self,
        metadata: &RoutingMetadata,
        payload: &OpaquePayload,
        now: i64,
    ) -> Result<ForwardPermit, RelayError> {
        // Admission runs before any forward side effect and before the payload is touched.
        self.limiter.admit_connection(&metadata.org_id, now)?;
        let Some(session) = self.sessions.get(&metadata.session_id) else {
            return Err(RelayError::UnknownSession);
        };
        if session.org_id != metadata.org_id
            || session.source != metadata.source
            || session.destination != metadata.destination
        {
            return Err(RelayError::PeerMismatch);
        }
        // Keep the payload argument live without reading its ciphertext.
        let _opaque = std::mem::size_of_val(payload);
        self.forwarded_frames = self.forwarded_frames.saturating_add(1);
        Ok(ForwardPermit {
            org_id: metadata.org_id.clone(),
            session_id: metadata.session_id.clone(),
        })
    }

    pub fn forward_envelope(
        &mut self,
        envelope: &RelayEnvelope,
        now: i64,
    ) -> Result<ForwardPermit, RelayError> {
        self.forward_frame(&envelope.metadata, &envelope.payload, now)
    }
}
