//! Sovereign local control plane (ADR-001).
//!
//! [`LocalControlPlane`] is the single-binary issuer. Identity, device enrollment,
//! and lease signing are separate types that share a [`ControlStore`]. The default
//! store is in-memory so tests do not need Postgres. [`migration_sql`] is the
//! Postgres schema those records persist to. This crate does not open a connection.

#![forbid(unsafe_code)]

mod enrollment;
mod identity;
mod lease;
mod memory;
mod password;
mod plane;
mod recording;
mod store;

pub use enrollment::{EnrollmentError, EnrollmentIssuer, EnrollmentRequest};
pub use identity::LocalIdentity;
pub use lease::{LeaseIssueError, LeaseIssuer, LeaseRequest};
pub use memory::MemoryStore;
pub use plane::{LocalControlPlane, PlaneError};
pub use recording::{ArchiveError, ArchivedEnvelope, RecordingArchive};
pub use store::{
    AccountRecord, ControlStore, EnrollmentRecord, LeaseRecord, OrgRecord, SessionRecord,
    StoreError,
};

/// Embedded Postgres migration. Apply it with an operator-supplied DSN out of band.
pub const MIGRATION_SQL: &str = include_str!("../migrations/0001_init.sql");

/// Ciphertext-only recording table. Apply it after [`MIGRATION_SQL`].
pub const RECORDING_MIGRATION_SQL: &str = include_str!("../migrations/0002_recordings.sql");

pub fn migration_count() -> usize {
    migrations().len()
}

pub fn migration_sql() -> &'static str {
    MIGRATION_SQL
}

pub fn migrations() -> [&'static str; 2] {
    [MIGRATION_SQL, RECORDING_MIGRATION_SQL]
}
