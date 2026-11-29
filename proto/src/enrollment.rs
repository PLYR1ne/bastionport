//! Org-bound device enrollment. These types are not identity-provider operations.
//!
//! An identity session cannot mint or stand in for one of these tokens. The token
//! is signed over the device public key and the org id.

use crate::id::{DeviceId, OrgId, TokenId};

/// Claims covered by an org-bound device enrollment token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentClaims {
    pub token_id: TokenId,
    pub org_id: OrgId,
    pub device_id: DeviceId,
    pub device_public_key: [u8; 32],
    pub generation: u64,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Enrollment token signed by the control plane's enrollment key, not by an IdP session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEnrollmentToken {
    pub claims: EnrollmentClaims,
    pub signature: [u8; 64],
}
