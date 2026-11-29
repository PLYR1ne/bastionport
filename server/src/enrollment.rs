//! Org-bound device enrollment issuer.
//!
//! The signing key is distinct from any identity session. `issue` does not accept
//! a session id. Verification checks the enrollment signature and the device key
//! stored with the token.

use enki_proto::{
    sign_enrollment, verify_enrollment, DeviceId, EnrollmentClaims, OrgId, SignedEnrollmentToken,
    SigningKey, TokenId, VerifyingKey,
};

use crate::store::{ControlStore, EnrollmentRecord, StoreError};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum EnrollmentError {
    #[error("enrollment signature did not verify")]
    BadSignature,
    #[error("enrollment token was not issued here")]
    Unknown,
    #[error("enrollment token has been revoked")]
    Revoked,
    #[error("enrollment token has expired")]
    Expired,
    #[error("enrollment token does not match the device public key")]
    DeviceKeyMismatch,
    #[error("org was not found")]
    NotFound,
    #[error("enrollment record conflicted")]
    Conflict,
    #[error("enrollment record was invalid")]
    Invalid,
    #[error("enrollment store is unavailable")]
    Unavailable,
}

pub struct EnrollmentRequest {
    pub org_id: OrgId,
    pub device_id: DeviceId,
    pub device_public_key: [u8; 32],
    pub ttl_secs: i64,
    pub generation: u64,
}

pub struct EnrollmentIssuer<S> {
    store: S,
    key: SigningKey,
    now: i64,
    next_id: u64,
    issued: u64,
}

impl<S> EnrollmentIssuer<S> {
    pub fn new(store: S, key: SigningKey) -> Self {
        Self {
            store,
            key,
            now: 0,
            next_id: 1,
            issued: 0,
        }
    }

    pub fn set_time(&mut self, now: i64) {
        self.now = now;
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    pub fn issued(&self) -> u64 {
        self.issued
    }
}

impl<S: ControlStore> EnrollmentIssuer<S> {
    pub fn issue(
        &mut self,
        request: EnrollmentRequest,
    ) -> Result<SignedEnrollmentToken, EnrollmentError> {
        if request.ttl_secs <= 0 {
            return Err(EnrollmentError::Expired);
        }
        let next = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let token_id =
            TokenId::new(format!("enr-{next:016x}")).map_err(|_| EnrollmentError::Invalid)?;
        let claims = EnrollmentClaims {
            token_id,
            org_id: request.org_id,
            device_id: request.device_id,
            device_public_key: request.device_public_key,
            generation: request.generation,
            issued_at: self.now,
            expires_at: self.now.saturating_add(request.ttl_secs),
        };
        let signed = sign_enrollment(&self.key, &claims);
        self.store
            .insert_enrollment(&EnrollmentRecord {
                signed: signed.clone(),
                revoked: false,
            })
            .map_err(map_store)?;
        self.issued = self.issued.saturating_add(1);
        Ok(signed)
    }

    pub fn verify(
        &self,
        token: &SignedEnrollmentToken,
    ) -> Result<EnrollmentClaims, EnrollmentError> {
        verify_enrollment(&self.key.verifying_key(), token)
            .map_err(|_| EnrollmentError::BadSignature)?;
        let Some(record) = self
            .store
            .enrollment(&token.claims.token_id)
            .map_err(map_store)?
        else {
            return Err(EnrollmentError::Unknown);
        };
        if record.revoked {
            return Err(EnrollmentError::Revoked);
        }
        if record.signed.claims.device_public_key != token.claims.device_public_key {
            return Err(EnrollmentError::DeviceKeyMismatch);
        }
        if record.signed != *token {
            return Err(EnrollmentError::BadSignature);
        }
        if self.now >= token.claims.expires_at || token.claims.expires_at <= token.claims.issued_at
        {
            return Err(EnrollmentError::Expired);
        }
        Ok(token.claims.clone())
    }
}

fn map_store(error: StoreError) -> EnrollmentError {
    match error {
        StoreError::NotFound => EnrollmentError::NotFound,
        StoreError::Duplicate | StoreError::Conflict => EnrollmentError::Conflict,
        StoreError::Unavailable(_) => EnrollmentError::Unavailable,
    }
}
