//! Signed T0–T3 leases. The agent verifies these locally. It never mints one.

use std::collections::BTreeSet;
use std::fmt;

use crate::id::{DeviceId, LeaseId, OrgId};

/// Ordered capability tier. A higher tier is a greater capability.
///
/// Offline, the agent may keep or lower the effective tier. It never raises one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Tier {
    T0 = 0,
    T1 = 1,
    T2 = 2,
    T3 = 3,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::T0 => "T0",
            Self::T1 => "T1",
            Self::T2 => "T2",
            Self::T3 => "T3",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Named capability inside a lease scope.
///
/// Screen and input are unreachable until the agent is org-bound, and then only
/// when the active lease scope includes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    Input,
    Screen,
}

impl Capability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Screen => "screen",
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Explicit capability set covered by a lease. Canonical form is sorted by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    capabilities: BTreeSet<Capability>,
}

impl Scope {
    pub fn new(capabilities: impl IntoIterator<Item = Capability>) -> Self {
        Self {
            capabilities: capabilities.into_iter().collect(),
        }
    }

    pub fn empty() -> Self {
        Self {
            capabilities: BTreeSet::new(),
        }
    }

    pub fn contains(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }

    pub fn canonical(&self) -> String {
        self.capabilities
            .iter()
            .map(|capability| capability.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// Control-plane lease. Validity is the closed-open interval `[issued_at, expires_at)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub org_id: OrgId,
    pub lease_id: LeaseId,
    pub device_id: DeviceId,
    pub tier: Tier,
    pub scope: Scope,
    pub generation: u64,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Lease plus the control-plane Ed25519 signature over [`crate::canonical_lease_bytes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedLease {
    pub lease: Lease,
    pub signature: [u8; 64],
}

/// Monotonic revocation watermark. Generations at or below `through_generation` are dead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationNotice {
    pub org_id: OrgId,
    pub device_id: DeviceId,
    pub through_generation: u64,
    pub issued_at: i64,
}

/// Signed revocation. The agent applies it only when the pinned key verifies it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRevocation {
    pub notice: RevocationNotice,
    pub signature: [u8; 64],
}
