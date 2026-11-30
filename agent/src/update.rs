//! Opt-in TUF-style update checks. Nothing is fetched.
//!
//! The caller presents metadata the device already has. A root version at or below
//! the pin is a rollback. A pin older than the new root's overlap floor missed the
//! rotation window and must re-enroll. Expiry is deny at `expires_at`, with no grace
//! and no clock-skew allowance. Targets are signed by the pinned root keys and are
//! refused when the pinned root itself is expired.

use enki_proto::{
    root_signing_bytes, sorted_root_keys, targets_signing_bytes, verify_threshold, RootMetadata,
    SignedRoot, SignedTargets, TargetsMetadata, UpdateSignError,
};

/// Why an opt-in update was refused. Refusal is the default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateError {
    BadSignature,
    ThresholdNotMet,
    InvalidMetadata,
    Rollback,
    Expired,
    NotYetValid,
    MustReenroll,
    RootMismatch,
    NotPinned,
    AlreadyPinned,
}

#[derive(Clone, Debug)]
struct PinnedRoot {
    version: u64,
    expires_at: i64,
    threshold: u16,
    keys: Vec<[u8; 32]>,
}

/// Device-side verifier. `now` is supplied by the caller so the decision is deterministic.
#[derive(Clone, Debug)]
pub struct UpdateVerifier {
    pin: PinnedRoot,
    targets_version: Option<u64>,
}

impl UpdateVerifier {
    /// Trust a self-signed root. This is the enrollment pin, not a rotation.
    pub fn pin_initial(signed: &SignedRoot, now: i64) -> Result<Self, UpdateError> {
        let (threshold, keys) = checked_root(&signed.root)?;
        check_window(signed.root.issued_at, signed.root.expires_at, now)?;
        let message = root_signing_bytes(&signed.root).map_err(map_sign)?;
        verify_threshold(&message, &signed.signatures, &keys, threshold).map_err(map_sign)?;
        Ok(Self {
            pin: PinnedRoot {
                version: signed.root.version,
                expires_at: signed.root.expires_at,
                threshold,
                keys,
            },
            targets_version: None,
        })
    }

    pub fn pinned_version(&self) -> u64 {
        self.pin.version
    }

    pub fn targets_version(&self) -> Option<u64> {
        self.targets_version
    }

    /// Accept a newer root signed by both the pinned threshold and the new threshold.
    ///
    /// A pin below `overlap_floor` returns [`UpdateError::MustReenroll`] and does not
    /// move the pin. Rollback and expiry do not move it either.
    pub fn verify_root(&mut self, signed: &SignedRoot, now: i64) -> Result<(), UpdateError> {
        let (threshold, keys) = checked_root(&signed.root)?;
        if signed.root.version <= self.pin.version {
            return Err(UpdateError::Rollback);
        }
        if self.pin.version < signed.root.overlap_floor {
            return Err(UpdateError::MustReenroll);
        }
        check_window(signed.root.issued_at, signed.root.expires_at, now)?;
        let message = root_signing_bytes(&signed.root).map_err(map_sign)?;
        verify_threshold(
            &message,
            &signed.signatures,
            &self.pin.keys,
            self.pin.threshold,
        )
        .map_err(map_sign)?;
        verify_threshold(&message, &signed.signatures, &keys, threshold).map_err(map_sign)?;
        self.pin = PinnedRoot {
            version: signed.root.version,
            expires_at: signed.root.expires_at,
            threshold,
            keys,
        };
        Ok(())
    }

    /// Accept a newer targets document signed by the pinned root keys.
    pub fn verify_targets(
        &mut self,
        signed: &SignedTargets,
        now: i64,
    ) -> Result<TargetsMetadata, UpdateError> {
        let message = targets_signing_bytes(&signed.targets).map_err(map_sign)?;
        if signed.targets.root_version != self.pin.version {
            return Err(UpdateError::RootMismatch);
        }
        if self
            .targets_version
            .is_some_and(|current| signed.targets.version <= current)
        {
            return Err(UpdateError::Rollback);
        }
        if now >= self.pin.expires_at {
            return Err(UpdateError::Expired);
        }
        check_window(signed.targets.issued_at, signed.targets.expires_at, now)?;
        verify_threshold(
            &message,
            &signed.signatures,
            &self.pin.keys,
            self.pin.threshold,
        )
        .map_err(map_sign)?;
        self.targets_version = Some(signed.targets.version);
        Ok(signed.targets.clone())
    }
}

fn checked_root(root: &RootMetadata) -> Result<(u16, Vec<[u8; 32]>), UpdateError> {
    sorted_root_keys(root).map_err(map_sign)
}

fn check_window(issued_at: i64, expires_at: i64, now: i64) -> Result<(), UpdateError> {
    if now < issued_at {
        return Err(UpdateError::NotYetValid);
    }
    if now >= expires_at {
        return Err(UpdateError::Expired);
    }
    Ok(())
}

fn map_sign(error: UpdateSignError) -> UpdateError {
    match error {
        UpdateSignError::BadSignature | UpdateSignError::DuplicateSignature => {
            UpdateError::BadSignature
        }
        UpdateSignError::ThresholdNotMet => UpdateError::ThresholdNotMet,
        UpdateSignError::InvalidMetadata => UpdateError::InvalidMetadata,
    }
}
