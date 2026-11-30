//! Deterministic lease verification.
//!
//! The verifier caches the last accepted lease, the pinned key, and a generation
//! counter. It does not mint a successor lease, extend expiry, or raise a tier
//! while offline.

use enki_proto::{
    verify_lease, verify_revocation, Lease, OrgId, Scope, SignedLease, SignedRevocation, Tier,
    VerifyingKey,
};

/// Clock-skew tolerance. ADR-001 requires this named constant in agent code.
///
/// It is not read from configuration, the environment, or a command-line flag.
/// Expiry does not gain this many extra seconds. A backward step of the agent
/// clock is denied even when it is within this many seconds.
pub const MAX_CLOCK_SKEW_SECS: i64 = 30;

/// Whether the control plane is reachable for a newly signed lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessMode {
    /// A freshly signed lease from the control plane may replace the cache.
    Online,
    /// Only the cached lease may be maintained, and its tier may not rise.
    Offline,
}

/// Why a lease or a capability was denied. Denial is the default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DenyReason {
    BadSignature,
    OrgMismatch,
    DeviceMismatch,
    Expired,
    ClockSkew,
    BackwardClock,
    OfflineEscalation,
    AutoChain,
    OfflineNoLease,
    Revoked,
    GenerationRegression,
    GenerationConflict,
    Unenrolled,
    DeviceKeyMismatch,
    EnrollmentExpired,
    ScopeDenied,
    NoActiveLease,
    InsufficientTier,
}

/// Org and control-plane key the agent trusts for leases and revocations.
#[derive(Clone, Debug)]
pub struct KeyPin {
    pub org_id: OrgId,
    pub verifying_key: VerifyingKey,
}

/// Result of an accepted verification. `tier` is the effective tier after any local reduction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseDecision {
    pub tier: Tier,
    pub signed_tier: Tier,
    pub scope: Scope,
    pub generation: u64,
    pub expires_at: i64,
}

#[derive(Clone, Debug)]
struct CachedLease {
    signed: SignedLease,
    ceiling: Tier,
}

/// Local lease checker. `now` is supplied by the caller so tests stay deterministic.
#[derive(Clone, Debug)]
pub struct LeaseVerifier {
    pin: KeyPin,
    cache: Option<CachedLease>,
    last_observed_unix: Option<i64>,
    revoked_through: Option<u64>,
}

impl LeaseVerifier {
    pub fn new(pin: KeyPin) -> Self {
        Self {
            pin,
            cache: None,
            last_observed_unix: None,
            revoked_through: None,
        }
    }

    pub fn pin(&self) -> &KeyPin {
        &self.pin
    }

    pub fn effective_tier(&self) -> Option<Tier> {
        self.cache
            .as_ref()
            .map(|cached| min_tier(cached.signed.lease.tier, cached.ceiling))
    }

    pub fn cached_generation(&self) -> Option<u64> {
        self.cache
            .as_ref()
            .map(|cached| cached.signed.lease.generation)
    }

    pub fn revoked_through(&self) -> Option<u64> {
        self.revoked_through
    }

    /// Verify `presented` at `now`.
    ///
    /// Offline mode refuses a different lease (no auto-chaining) and refuses a
    /// higher signed tier (no escalation). Expiry is deny, with no grace period.
    pub fn evaluate(
        &mut self,
        presented: &SignedLease,
        now: i64,
        mode: AccessMode,
    ) -> Result<LeaseDecision, DenyReason> {
        if presented.lease.org_id != self.pin.org_id {
            return Err(DenyReason::OrgMismatch);
        }
        if verify_lease(&self.pin.verifying_key, presented).is_err() {
            return Err(DenyReason::BadSignature);
        }
        self.observe_clock(now)?;
        enforce_time(&presented.lease, now)?;
        self.enforce_revocation(presented.lease.generation)?;
        self.enforce_generation(presented)?;
        self.enforce_offline(presented, mode)?;
        let ceiling = self.accept(presented, mode);
        Ok(LeaseDecision {
            tier: min_tier(presented.lease.tier, ceiling),
            signed_tier: presented.lease.tier,
            scope: presented.lease.scope.clone(),
            generation: presented.lease.generation,
            expires_at: presented.lease.expires_at,
        })
    }

    /// Apply a control-plane revocation. The floor only moves forward.
    pub fn apply_revocation(
        &mut self,
        signed: &SignedRevocation,
        now: i64,
    ) -> Result<(), DenyReason> {
        if signed.notice.org_id != self.pin.org_id {
            return Err(DenyReason::OrgMismatch);
        }
        if verify_revocation(&self.pin.verifying_key, signed).is_err() {
            return Err(DenyReason::BadSignature);
        }
        self.observe_clock(now)?;
        let limit = now
            .checked_add(MAX_CLOCK_SKEW_SECS)
            .ok_or(DenyReason::ClockSkew)?;
        if signed.notice.issued_at > limit {
            return Err(DenyReason::ClockSkew);
        }
        self.raise_floor(signed.notice.through_generation);
        Ok(())
    }

    /// Lower the effective tier of the cached lease. Raising it is denied.
    pub fn reduce_effective_tier(&mut self, tier: Tier) -> Result<(), DenyReason> {
        let cached = self.cache.as_mut().ok_or(DenyReason::NoActiveLease)?;
        if tier > cached.signed.lease.tier || tier > cached.ceiling {
            return Err(DenyReason::OfflineEscalation);
        }
        cached.ceiling = tier;
        Ok(())
    }

    pub(crate) fn cached_lease(&self) -> Option<&SignedLease> {
        self.cache.as_ref().map(|cached| &cached.signed)
    }

    pub(crate) fn observe_clock(&mut self, now: i64) -> Result<(), DenyReason> {
        if let Some(previous) = self.last_observed_unix {
            if now < previous {
                return Err(DenyReason::BackwardClock);
            }
        }
        self.last_observed_unix = Some(now);
        Ok(())
    }

    fn enforce_revocation(&self, generation: u64) -> Result<(), DenyReason> {
        if self
            .revoked_through
            .is_some_and(|floor| generation <= floor)
        {
            Err(DenyReason::Revoked)
        } else {
            Ok(())
        }
    }

    fn enforce_generation(&self, presented: &SignedLease) -> Result<(), DenyReason> {
        let Some(cached) = &self.cache else {
            return Ok(());
        };
        match presented
            .lease
            .generation
            .cmp(&cached.signed.lease.generation)
        {
            std::cmp::Ordering::Less => Err(DenyReason::GenerationRegression),
            std::cmp::Ordering::Equal
                if presented.lease.lease_id != cached.signed.lease.lease_id =>
            {
                Err(DenyReason::GenerationConflict)
            }
            std::cmp::Ordering::Equal | std::cmp::Ordering::Greater => Ok(()),
        }
    }

    fn enforce_offline(&self, presented: &SignedLease, mode: AccessMode) -> Result<(), DenyReason> {
        if mode != AccessMode::Offline {
            return Ok(());
        }
        let Some(cached) = &self.cache else {
            return Err(DenyReason::OfflineNoLease);
        };
        if presented.lease.tier > cached.signed.lease.tier {
            return Err(DenyReason::OfflineEscalation);
        }
        if presented.lease.lease_id != cached.signed.lease.lease_id
            || presented.lease.generation != cached.signed.lease.generation
        {
            return Err(DenyReason::AutoChain);
        }
        Ok(())
    }

    fn accept(&mut self, presented: &SignedLease, mode: AccessMode) -> Tier {
        let ceiling = match (&self.cache, mode) {
            (Some(cached), AccessMode::Offline) => cached.ceiling,
            (Some(cached), AccessMode::Online)
                if cached.signed.lease.lease_id == presented.lease.lease_id
                    && cached.signed.lease.generation == presented.lease.generation =>
            {
                cached.ceiling
            }
            _ => presented.lease.tier,
        };
        if mode == AccessMode::Online {
            self.cache = Some(CachedLease {
                signed: presented.clone(),
                ceiling,
            });
        }
        ceiling
    }

    fn raise_floor(&mut self, through: u64) {
        self.revoked_through = Some(match self.revoked_through {
            Some(current) => current.max(through),
            None => through,
        });
    }
}

fn enforce_time(lease: &Lease, now: i64) -> Result<(), DenyReason> {
    let limit = now
        .checked_add(MAX_CLOCK_SKEW_SECS)
        .ok_or(DenyReason::ClockSkew)?;
    if lease.issued_at > limit {
        return Err(DenyReason::ClockSkew);
    }
    // Expiry is deny at `expires_at`. Skew is not added, and there is no grace.
    if lease.expires_at <= lease.issued_at || now >= lease.expires_at {
        return Err(DenyReason::Expired);
    }
    Ok(())
}

fn min_tier(left: Tier, right: Tier) -> Tier {
    left.min(right)
}
