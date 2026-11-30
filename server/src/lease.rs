//! Control-plane lease issuer and revocation floor.
//!
//! Signatures are produced with the lease key. That key is not the enrollment key
//! and it is not an identity session.

use enki_proto::{
    sign_lease, sign_revocation, DeviceId, Lease, LeaseId, OrgId, Scope, SignedLease,
    SignedRevocation, SigningKey, Tier, VerifyingKey,
};

use crate::store::{ControlStore, LeaseRecord, StoreError};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum LeaseIssueError {
    #[error("lease generation is at or below the revocation floor")]
    Revoked,
    #[error("lease lifetime must be positive")]
    Expired,
    #[error("org was not found")]
    NotFound,
    #[error("lease generation was already issued")]
    GenerationConflict,
    #[error("lease record was invalid")]
    Invalid,
    #[error("lease store is unavailable")]
    Unavailable,
}

pub struct LeaseRequest {
    pub org_id: OrgId,
    pub device_id: DeviceId,
    pub tier: Tier,
    pub scope: Scope,
    pub generation: u64,
    pub ttl_secs: i64,
}

pub struct LeaseIssuer<S> {
    store: S,
    key: SigningKey,
    now: i64,
    next_id: u64,
}

impl<S> LeaseIssuer<S> {
    pub fn new(store: S, key: SigningKey) -> Self {
        Self {
            store,
            key,
            now: 0,
            next_id: 1,
        }
    }

    pub fn set_time(&mut self, now: i64) {
        self.now = now;
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }
}

impl<S: ControlStore> LeaseIssuer<S> {
    pub fn issue(&mut self, request: LeaseRequest) -> Result<SignedLease, LeaseIssueError> {
        if request.ttl_secs <= 0 {
            return Err(LeaseIssueError::Expired);
        }
        if let Some(floor) = self
            .store
            .revocation_floor(&request.org_id, &request.device_id)
            .map_err(map_store)?
        {
            if request.generation <= floor {
                return Err(LeaseIssueError::Revoked);
            }
        }
        let next = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let lease_id =
            LeaseId::new(format!("lease-{next:016x}")).map_err(|_| LeaseIssueError::Invalid)?;
        let lease = Lease {
            org_id: request.org_id,
            lease_id,
            device_id: request.device_id,
            tier: request.tier,
            scope: request.scope,
            generation: request.generation,
            issued_at: self.now,
            expires_at: self.now.saturating_add(request.ttl_secs),
        };
        let signed = sign_lease(&self.key, &lease);
        self.store
            .insert_lease(&LeaseRecord {
                signed: signed.clone(),
                revoked: false,
            })
            .map_err(map_store)?;
        Ok(signed)
    }

    pub fn revoke_through(
        &mut self,
        org_id: &OrgId,
        device_id: &DeviceId,
        through_generation: u64,
    ) -> Result<SignedRevocation, LeaseIssueError> {
        let notice = enki_proto::RevocationNotice {
            org_id: org_id.clone(),
            device_id: device_id.clone(),
            through_generation,
            issued_at: self.now,
        };
        let signed = sign_revocation(&self.key, &notice);
        self.store
            .raise_revocation_floor(org_id, device_id, through_generation)
            .map_err(map_store)?;
        Ok(signed)
    }
}

fn map_store(error: StoreError) -> LeaseIssueError {
    match error {
        StoreError::NotFound => LeaseIssueError::NotFound,
        StoreError::Duplicate | StoreError::Conflict => LeaseIssueError::GenerationConflict,
        StoreError::Unavailable(_) => LeaseIssueError::Unavailable,
    }
}
