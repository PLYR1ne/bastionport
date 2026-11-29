//! Device agent security core (ADR-001).
//!
//! Signed binaries boot in enrollment-only mode. Screen and input stay unreachable
//! until an org-bound device token is verified. Lease decisions are local: expiry
//! denies, a backward clock denies, and an offline agent cannot raise its tier.
//!
//! Telemetry is a non-default Cargo feature with no crates behind it. The default
//! build does not compile a telemetry sink.

#![forbid(unsafe_code)]

pub mod agent;
pub mod capture;
pub mod codec;
pub mod input;
pub mod lease;
pub mod offline;
pub mod session;
pub mod tray;
pub mod update;

pub use agent::{Agent, SealError};
pub use capture::{CaptureError, CapturedFrame, HeadlessCapture, ScreenCaptureBackend};
pub use codec::{CodecError, EncodedAccessUnit, UncompressedPlugin, VideoCodecPlugin};
pub use input::{HeadlessInjector, InputError, InputEvent, InputInjector, InputKind};
pub use lease::{
    AccessMode, DenyReason, KeyPin, LeaseDecision, LeaseVerifier, MAX_CLOCK_SKEW_SECS,
};
pub use offline::{verify_lease_document, verify_tuf_documents, OfflineError};
pub use session::{
    AgentRuntime, AgentSessionGuard, SessionError, ENCODE_TIER, INPUT_TIER, SCREEN_TIER, TRAY_TIER,
};
pub use tray::{enrollment_only_report, RecordingTray, TrayObserver, TraySnapshot};
pub use update::{UpdateError, UpdateVerifier};

/// `true` only when this crate is built with `--features telemetry`.
pub const TELEMETRY_ENABLED: bool = cfg!(feature = "telemetry");

#[cfg(all(test, feature = "telemetry"))]
compile_error!("the default test build must not enable the telemetry feature");

/// Local-only marker compiled exclusively behind the `telemetry` feature.
///
/// The feature adds no dependencies and this module does not open a socket.
#[cfg(feature = "telemetry")]
pub mod telemetry {
    pub fn status() -> &'static str {
        "telemetry feature enabled; no network sink is linked"
    }
}
