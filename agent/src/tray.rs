//! Read-only tray snapshot.
//!
//! [`TrayObserver::observe`] receives a display snapshot. The trait does not
//! take a signing key, a lease body, or a mutable control plane, so an
//! implementation cannot approve, mint, or raise a lease through this type.

use enki_proto::Tier;

/// Enrolled org name and the active lease tier and expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraySnapshot {
    org_name: String,
    tier: Tier,
    expires_at: i64,
}

impl TraySnapshot {
    pub(crate) fn new(org_name: String, tier: Tier, expires_at: i64) -> Self {
        Self {
            org_name,
            tier,
            expires_at,
        }
    }

    pub fn org_name(&self) -> &str {
        &self.org_name
    }

    pub fn tier(&self) -> Tier {
        self.tier
    }

    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

/// Displays a [`TraySnapshot`]. It has no path back to lease issuance.
pub trait TrayObserver {
    fn observe(&mut self, snapshot: &TraySnapshot);
}

/// Keeps the latest snapshot for tests.
#[derive(Clone, Debug, Default)]
pub struct RecordingTray {
    latest: Option<TraySnapshot>,
}

impl RecordingTray {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn latest(&self) -> Option<&TraySnapshot> {
        self.latest.as_ref()
    }
}

impl TrayObserver for RecordingTray {
    fn observe(&mut self, snapshot: &TraySnapshot) {
        self.latest = Some(snapshot.clone());
    }
}
