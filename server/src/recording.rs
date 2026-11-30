//! Ciphertext archive for session recordings.
//!
//! The org recording private key is not a field and not a parameter. Stored bytes
//! are the opaque envelope the agent already sealed. This type cannot decrypt them.

use enki_proto::{OrgId, RendezvousId};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ArchiveError {
    #[error("recording envelope was empty")]
    Empty,
}

/// One opaque envelope, mirrored by `recording_envelopes.ciphertext`.
#[derive(Clone, PartialEq, Eq)]
pub struct ArchivedEnvelope {
    pub org_id: OrgId,
    pub session_id: RendezvousId,
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for ArchivedEnvelope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ArchivedEnvelope")
            .field("org_id", &self.org_id)
            .field("session_id", &self.session_id)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// In-memory ciphertext store. Postgres persists the same shape.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingArchive {
    records: Vec<ArchivedEnvelope>,
}

impl RecordingArchive {
    pub fn store(
        &mut self,
        org_id: OrgId,
        session_id: RendezvousId,
        ciphertext: Vec<u8>,
    ) -> Result<(), ArchiveError> {
        if ciphertext.is_empty() {
            return Err(ArchiveError::Empty);
        }
        self.records.push(ArchivedEnvelope {
            org_id,
            session_id,
            ciphertext,
        });
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<&ArchivedEnvelope> {
        self.records.get(index)
    }
}
