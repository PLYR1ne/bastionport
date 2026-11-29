//! Read-only tray snapshot.
//!
//! [`TrayObserver::observe`] receives a display snapshot. The trait does not
//! take a signing key, a lease body, or a mutable control plane, so an
//! implementation cannot approve, mint, or raise a lease through this type.
//! The product name on the label comes from [`enki_proto::DISPLAY_NAME`].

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

    /// Product name shown beside the org. Sourced from brand metadata.
    pub fn product_name(&self) -> &'static str {
        enki_proto::DISPLAY_NAME
    }

    /// Tray label: product, org, tier, and expiry.
    pub fn label(&self) -> String {
        format!(
            "{product} org={org} tier={tier} expires_at={expires}",
            product = self.product_name(),
            org = self.org_name,
            tier = self.tier,
            expires = self.expires_at,
        )
    }
}

/// Boot report for a signed binary that has not bound an org.
pub fn enrollment_only_report() -> String {
    format!(
        "\
state: enrollment-only
enrolled: false
screen: unreachable
input: unreachable
tray: {product}: enrollment-only; no org; no lease
config_dir: {config}
",
        product = enki_proto::DISPLAY_NAME,
        config = enki_proto::CONFIG_DIR_NAME,
    )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_label_uses_brand_metadata() {
        let snapshot = TraySnapshot::new("Acme".to_string(), Tier::T1, 50);
        assert_eq!(snapshot.product_name(), enki_proto::DISPLAY_NAME);
        assert_eq!(
            snapshot.label(),
            format!(
                "{product} org=Acme tier=T1 expires_at=50",
                product = enki_proto::DISPLAY_NAME
            )
        );
        let report = enrollment_only_report();
        assert!(report.contains("state: enrollment-only"));
        assert!(report.contains(enki_proto::DISPLAY_NAME));
        assert!(report.contains(enki_proto::CONFIG_DIR_NAME));
        assert!(report.contains("no lease"));
    }
}
