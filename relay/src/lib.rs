//! Metadata-only rendezvous broker (ADR-001).
//!
//! The broker stores session routing records and never stores frame bytes. Per-org
//! limits on rendezvous metadata and connection attempts run before a frame is
//! forwarded. Frame contents are not inspected.

#![forbid(unsafe_code)]

mod broker;
mod config;
mod endpoint;
mod limit;

pub use broker::{ForwardPermit, SessionBroker, SessionMetadata};
pub use config::{parse_relay_config, ConfigError, RelaySettings, DEFAULT_LISTEN_PORT};
pub use endpoint::{serve_one, RelayServeError};
pub use enki_proto::{OpaquePayload, RelayEnvelope, RoutingMetadata};
pub use limit::{LimitKind, LimitPolicy, OrgRateLimiter};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum RelayError {
    #[error("org rate limit exceeded for {0:?}")]
    RateLimited(LimitKind),
    #[error("rendezvous session was not found")]
    UnknownSession,
    #[error("frame metadata does not match the rendezvous session")]
    PeerMismatch,
    #[error("rate limit window must be positive")]
    InvalidPolicy,
}
