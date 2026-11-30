//! Persistence port. Postgres is the production record; tests use [`crate::MemoryStore`].

use enki_proto::{
    AccountId, DeviceId, LeaseId, OrgId, SessionId, SignedEnrollmentToken, SignedLease, TokenId,
};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum StoreError {
    #[error("record already exists")]
    Duplicate,
    #[error("record was not found")]
    NotFound,
    #[error("record conflicted with a stored invariant")]
    Conflict,
    #[error("postgres store is unavailable: {0}")]
    Unavailable(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgRecord {
    pub org_id: OrgId,
    pub display_name: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRecord {
    pub account_id: AccountId,
    pub org_id: OrgId,
    pub username: String,
    pub password_salt: [u8; 16],
    pub password_hash: [u8; 32],
    pub roles: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub session_id: SessionId,
    pub account_id: AccountId,
    pub org_id: OrgId,
    pub username: String,
    pub roles: Vec<String>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentRecord {
    pub signed: SignedEnrollmentToken,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseRecord {
    pub signed: SignedLease,
    pub revoked: bool,
}

/// Records mirrored by `migrations/0001_init.sql`.
pub trait ControlStore {
    fn insert_org(&mut self, org: &OrgRecord) -> Result<(), StoreError>;
    fn insert_account(&mut self, account: &AccountRecord) -> Result<(), StoreError>;
    fn account_by_username(
        &self,
        org_id: &OrgId,
        username: &str,
    ) -> Result<Option<AccountRecord>, StoreError>;
    fn insert_session(&mut self, session: &SessionRecord) -> Result<(), StoreError>;
    fn session(&self, session_id: &SessionId) -> Result<Option<SessionRecord>, StoreError>;
    fn revoke_session(&mut self, session_id: &SessionId) -> Result<(), StoreError>;
    fn insert_enrollment(&mut self, record: &EnrollmentRecord) -> Result<(), StoreError>;
    fn enrollment(&self, token_id: &TokenId) -> Result<Option<EnrollmentRecord>, StoreError>;
    fn insert_lease(&mut self, record: &LeaseRecord) -> Result<(), StoreError>;
    fn revocation_floor(
        &self,
        org_id: &OrgId,
        device_id: &DeviceId,
    ) -> Result<Option<u64>, StoreError>;
    fn raise_revocation_floor(
        &mut self,
        org_id: &OrgId,
        device_id: &DeviceId,
        through_generation: u64,
    ) -> Result<u64, StoreError>;
    fn lease_by_id(&self, lease_id: &LeaseId) -> Result<Option<LeaseRecord>, StoreError>;
    /// True after the first org row exists. Bootstrap uses this to close setup.
    fn has_any_org(&self) -> Result<bool, StoreError>;
    /// Insert an org and its initial account in one transaction.
    ///
    /// A failure leaves neither row, so a failed bootstrap can be retried.
    fn insert_org_and_account(
        &mut self,
        org: &OrgRecord,
        account: &AccountRecord,
    ) -> Result<(), StoreError>;
}
