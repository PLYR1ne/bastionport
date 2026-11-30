//! Identity provider surface. Enrollment is intentionally absent.

use std::fmt;

use crate::id::{AccountId, OrgId, SessionId};

/// Local-issuer credentials. The password is redacted in `Debug`.
pub struct Credentials {
    pub org_id: OrgId,
    pub username: String,
    pub password: String,
    pub now: i64,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("org_id", &self.org_id)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("now", &self.now)
            .finish()
    }
}

/// Session minted by [`IdentityProvider::authenticate`]. This is not a device token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedSession {
    pub session_id: SessionId,
    pub org_id: OrgId,
    pub account_id: AccountId,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Org membership owned by the control plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgResolution {
    pub org_id: OrgId,
    pub account_id: AccountId,
    pub username: String,
    pub roles: Vec<String>,
}

/// Failures from the identity surface. Device enrollment has its own error type.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum IdentityError {
    #[error("credentials were rejected")]
    BadCredentials,
    #[error("session was not found")]
    UnknownSession,
    #[error("session has been revoked")]
    Revoked,
    #[error("session has expired")]
    Expired,
    #[error("record already exists")]
    Conflict,
    #[error("required record was not found")]
    NotFound,
    #[error("identity record was invalid")]
    Invalid,
    #[error("identity store is unavailable")]
    Unavailable,
}

/// Sovereign identity surface (ADR-001).
///
/// Implementations authenticate a person, resolve the org the control plane owns,
/// and revoke a session. They do not issue device enrollment tokens.
pub trait IdentityProvider {
    fn authenticate(
        &mut self,
        credentials: &Credentials,
    ) -> Result<AuthenticatedSession, IdentityError>;

    fn resolve_org(&self, session: &AuthenticatedSession) -> Result<OrgResolution, IdentityError>;

    fn revoke(&mut self, session_id: &SessionId) -> Result<(), IdentityError>;
}
