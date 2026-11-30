//! Composes the local identity provider, the enrollment issuer, and the lease issuer.
//!
//! The three pieces share a store and do not share a key. Identity has no signing key.

use std::cell::RefCell;
use std::rc::Rc;

use enki_proto::{
    AccountId, AuthenticatedSession, Credentials, DeviceId, IdentityError, IdentityProvider, OrgId,
    OrgResolution, SessionId, SignedEnrollmentToken, SignedLease, SignedRevocation, SigningKey,
    VerifyingKey,
};

use crate::enrollment::{EnrollmentError, EnrollmentIssuer, EnrollmentRequest};
use crate::identity::LocalIdentity;
use crate::lease::{LeaseIssueError, LeaseIssuer, LeaseRequest};
use crate::memory::MemoryStore;
use crate::store::{ControlStore, SessionRecord};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum PlaneError {
    #[error("lease signing key and enrollment signing key must differ")]
    KeysMustDiffer,
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Enrollment(#[from] EnrollmentError),
    #[error(transparent)]
    Lease(#[from] LeaseIssueError),
}

pub struct LocalControlPlane<S> {
    identity: LocalIdentity<S>,
    enrollment: EnrollmentIssuer<S>,
    leases: LeaseIssuer<S>,
}

impl LocalControlPlane<Rc<RefCell<MemoryStore>>> {
    /// Bootstrap the air-gapped issuer on the in-memory store.
    ///
    /// The two seeds must produce different public keys so an enrollment signature
    /// cannot be confused with a lease signature.
    pub fn bootstrap(
        lease_seed: &[u8; 32],
        enrollment_seed: &[u8; 32],
    ) -> Result<Self, PlaneError> {
        let store = Rc::new(RefCell::new(MemoryStore::default()));
        Self::open(store, lease_seed, enrollment_seed)
    }
}

impl<S: ControlStore + Clone> LocalControlPlane<S> {
    /// Share one store across identity, enrollment, and lease issuance.
    ///
    /// The two seeds must produce different public keys so an enrollment signature
    /// cannot be confused with a lease signature.
    pub fn open(
        store: S,
        lease_seed: &[u8; 32],
        enrollment_seed: &[u8; 32],
    ) -> Result<Self, PlaneError> {
        let lease_key = SigningKey::from_bytes(lease_seed);
        let enrollment_key = SigningKey::from_bytes(enrollment_seed);
        if lease_key.verifying_key().to_bytes() == enrollment_key.verifying_key().to_bytes() {
            return Err(PlaneError::KeysMustDiffer);
        }
        Ok(Self {
            identity: LocalIdentity::new(store.clone()),
            enrollment: EnrollmentIssuer::new(store.clone(), enrollment_key),
            leases: LeaseIssuer::new(store, lease_key),
        })
    }
}

impl<S: ControlStore> LocalControlPlane<S> {
    pub fn set_time(&mut self, now: i64) {
        self.identity.set_time(now);
        self.enrollment.set_time(now);
        self.leases.set_time(now);
    }

    pub fn set_session_ttl_secs(&mut self, ttl_secs: i64) {
        self.identity.set_session_ttl_secs(ttl_secs);
    }

    pub fn create_org(
        &mut self,
        org_id: OrgId,
        display_name: impl Into<String>,
        now: i64,
    ) -> Result<(), IdentityError> {
        self.identity.create_org(org_id, display_name, now)
    }

    pub fn create_org_with_admin(
        &mut self,
        org_id: OrgId,
        display_name: impl Into<String>,
        username: impl Into<String>,
        password: &str,
        now: i64,
    ) -> Result<AccountId, IdentityError> {
        self.identity
            .create_org_with_admin(org_id, display_name, username, password, now)
    }

    pub fn create_account(
        &mut self,
        org_id: OrgId,
        username: impl Into<String>,
        password: &str,
    ) -> Result<AccountId, IdentityError> {
        self.identity.create_account(org_id, username, password)
    }

    pub fn create_account_with_roles(
        &mut self,
        org_id: OrgId,
        username: impl Into<String>,
        password: &str,
        roles: &[&str],
    ) -> Result<AccountId, IdentityError> {
        self.identity
            .create_account_with_roles(org_id, username, password, roles)
    }

    pub fn issue_enrollment(
        &mut self,
        request: EnrollmentRequest,
    ) -> Result<SignedEnrollmentToken, EnrollmentError> {
        self.enrollment.issue(request)
    }

    pub fn verify_enrollment(
        &self,
        token: &SignedEnrollmentToken,
    ) -> Result<enki_proto::EnrollmentClaims, EnrollmentError> {
        self.enrollment.verify(token)
    }

    pub fn enrollment_issued(&self) -> u64 {
        self.enrollment.issued()
    }

    pub fn issue_lease(&mut self, request: LeaseRequest) -> Result<SignedLease, LeaseIssueError> {
        self.leases.issue(request)
    }

    pub fn revoke_leases_through(
        &mut self,
        org_id: &OrgId,
        device_id: &DeviceId,
        through_generation: u64,
    ) -> Result<SignedRevocation, LeaseIssueError> {
        self.leases
            .revoke_through(org_id, device_id, through_generation)
    }

    pub fn lease_public_key(&self) -> VerifyingKey {
        self.leases.public_key()
    }

    pub fn enrollment_public_key(&self) -> VerifyingKey {
        self.enrollment.public_key()
    }

    pub fn identity_mut(&mut self) -> &mut LocalIdentity<S> {
        &mut self.identity
    }

    pub fn has_any_org(&self) -> Result<bool, IdentityError> {
        self.identity.has_any_org()
    }

    pub fn live_session(
        &self,
        session_id: &SessionId,
        now: i64,
    ) -> Result<SessionRecord, IdentityError> {
        self.identity.live_session(session_id, now)
    }

    pub fn session_record(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionRecord>, IdentityError> {
        self.identity.session_record(session_id)
    }
}

impl<S: ControlStore> IdentityProvider for LocalControlPlane<S> {
    fn authenticate(
        &mut self,
        credentials: &Credentials,
    ) -> Result<AuthenticatedSession, IdentityError> {
        self.set_time(credentials.now);
        self.identity.authenticate(credentials)
    }

    fn resolve_org(&self, session: &AuthenticatedSession) -> Result<OrgResolution, IdentityError> {
        self.identity.resolve_org(session)
    }

    fn revoke(&mut self, session_id: &SessionId) -> Result<(), IdentityError> {
        self.identity.revoke(session_id)
    }
}
