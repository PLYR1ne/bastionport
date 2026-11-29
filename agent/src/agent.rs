//! Enrollment-only boot. Screen and input consult the lease only after the device is org-bound.

use enki_proto::{
    verify_enrollment, Capability, SignedEnrollmentToken, SignedLease, SigningKey, VerifyingKey,
};

use crate::lease::{AccessMode, DenyReason, KeyPin, LeaseDecision, LeaseVerifier};

#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedEnrollment {
    org_id: enki_proto::OrgId,
    device_id: enki_proto::DeviceId,
}

#[derive(Clone, Debug)]
enum BootState {
    EnrollmentOnly,
    OrgBound(VerifiedEnrollment),
}

/// Device agent. Constructed with [`Agent::boot`], which holds no lease and no org binding.
#[derive(Clone, Debug)]
pub struct Agent {
    device_public: [u8; 32],
    enrollment_key: VerifyingKey,
    boot: BootState,
    verifier: LeaseVerifier,
}

impl Agent {
    /// Start in enrollment-only mode.
    ///
    /// `device_secret` is used to derive the public key the enrollment token must
    /// name, then dropped. The agent does not retain a signing key in this gate.
    pub fn boot(device_secret: &[u8; 32], enrollment_key: VerifyingKey, pin: KeyPin) -> Self {
        let device_public = SigningKey::from_bytes(device_secret)
            .verifying_key()
            .to_bytes();
        Self {
            device_public,
            enrollment_key,
            boot: BootState::EnrollmentOnly,
            verifier: LeaseVerifier::new(pin),
        }
    }

    pub fn device_public_key(&self) -> [u8; 32] {
        self.device_public
    }

    pub fn is_enrolled(&self) -> bool {
        matches!(self.boot, BootState::OrgBound(_))
    }

    pub fn effective_tier(&self) -> Option<enki_proto::Tier> {
        self.verifier.effective_tier()
    }

    /// Bind the agent to an org. Fails closed on a bad signature, a foreign device key, or expiry.
    pub fn bind_enrollment(
        &mut self,
        token: &SignedEnrollmentToken,
        now: i64,
    ) -> Result<(), DenyReason> {
        if verify_enrollment(&self.enrollment_key, token).is_err() {
            return Err(DenyReason::BadSignature);
        }
        let claims = &token.claims;
        if claims.org_id != self.verifier.pin().org_id {
            return Err(DenyReason::OrgMismatch);
        }
        if claims.device_public_key != self.device_public {
            return Err(DenyReason::DeviceKeyMismatch);
        }
        self.verifier.observe_clock(now)?;
        let limit = now
            .checked_add(crate::MAX_CLOCK_SKEW_SECS)
            .ok_or(DenyReason::ClockSkew)?;
        if claims.issued_at > limit {
            return Err(DenyReason::ClockSkew);
        }
        if claims.expires_at <= claims.issued_at || now >= claims.expires_at {
            return Err(DenyReason::EnrollmentExpired);
        }
        self.boot = BootState::OrgBound(VerifiedEnrollment {
            org_id: claims.org_id.clone(),
            device_id: claims.device_id.clone(),
        });
        Ok(())
    }

    /// Present a control-plane lease. Unenrolled agents refuse before the lease is cached.
    pub fn present_lease(
        &mut self,
        signed: &SignedLease,
        now: i64,
        mode: AccessMode,
    ) -> Result<LeaseDecision, DenyReason> {
        let enrolled = self.enrolled()?;
        if signed.lease.device_id != enrolled.device_id {
            return Err(DenyReason::DeviceMismatch);
        }
        self.verifier.evaluate(signed, now, mode)
    }

    pub fn apply_revocation(
        &mut self,
        signed: &enki_proto::SignedRevocation,
        now: i64,
    ) -> Result<(), DenyReason> {
        self.verifier.apply_revocation(signed, now)
    }

    pub fn reduce_effective_tier(&mut self, tier: enki_proto::Tier) -> Result<(), DenyReason> {
        self.enrolled()?;
        self.verifier.reduce_effective_tier(tier)
    }

    pub fn access_screen(&mut self, now: i64) -> Result<LeaseDecision, DenyReason> {
        self.authorize(Capability::Screen, now)
    }

    pub fn access_input(&mut self, now: i64) -> Result<LeaseDecision, DenyReason> {
        self.authorize(Capability::Input, now)
    }

    fn authorize(&mut self, capability: Capability, now: i64) -> Result<LeaseDecision, DenyReason> {
        let enrolled = self.enrolled()?.clone();
        let signed = self
            .verifier
            .cached_lease()
            .cloned()
            .ok_or(DenyReason::NoActiveLease)?;
        let decision = self.verifier.evaluate(&signed, now, AccessMode::Offline)?;
        if enrolled.device_id != signed.lease.device_id {
            return Err(DenyReason::DeviceMismatch);
        }
        if !decision.scope.contains(capability) {
            return Err(DenyReason::ScopeDenied);
        }
        Ok(decision)
    }

    fn enrolled(&self) -> Result<&VerifiedEnrollment, DenyReason> {
        match &self.boot {
            BootState::OrgBound(enrollment) => Ok(enrollment),
            BootState::EnrollmentOnly => Err(DenyReason::Unenrolled),
        }
    }
}
