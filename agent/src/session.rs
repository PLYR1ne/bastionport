//! Session guard for capture, input, and the read-only tray.
//!
//! Every capture or input call checks org-bound enrollment and the cached lease
//! before the backend is invoked. The tray observer only receives a snapshot.

use enki_proto::{
    CertifiedIdentity, ClientStream, LoopbackAddr, ServerPin, SignedEnrollmentToken, SignedLease,
    Tier, TransportError,
};

use crate::agent::Agent;
use crate::capture::{CaptureError, CapturedFrame, ScreenCaptureBackend};
use crate::codec::{CodecError, EncodedAccessUnit, VideoCodecPlugin};
use crate::input::{InputError, InputEvent, InputInjector};
use crate::lease::{AccessMode, DenyReason, KeyPin, LeaseDecision};
use crate::tray::{TrayObserver, TraySnapshot};

/// Minimum tier for tray display. Any accepted lease is at least T0.
pub const TRAY_TIER: Tier = Tier::T0;
/// Screen capture requires T1 or higher plus the screen capability.
pub const SCREEN_TIER: Tier = Tier::T1;
/// Input injection requires T2 or higher plus the input capability.
pub const INPUT_TIER: Tier = Tier::T2;
/// Encoding a captured frame for a session requires T3.
pub const ENCODE_TIER: Tier = Tier::T3;

#[derive(Debug)]
pub enum SessionError {
    Denied(DenyReason),
    Capture(CaptureError),
    Input(InputError),
    Codec(CodecError),
    Transport(TransportError),
    MissingOrgName,
}

/// Borrows the agent and applies a tier floor on top of lease verification.
pub struct AgentSessionGuard<'a> {
    agent: &'a mut Agent,
}

impl AgentSessionGuard<'_> {
    pub fn authorize_capability(
        &mut self,
        capability: enki_proto::Capability,
        minimum: Tier,
        now: i64,
    ) -> Result<LeaseDecision, DenyReason> {
        let decision = match capability {
            enki_proto::Capability::Screen => self.agent.access_screen(now)?,
            enki_proto::Capability::Input => self.agent.access_input(now)?,
        };
        if decision.tier < minimum {
            return Err(DenyReason::InsufficientTier);
        }
        Ok(decision)
    }

    pub fn authorize_tier(&mut self, minimum: Tier, now: i64) -> Result<LeaseDecision, DenyReason> {
        let decision = self.agent.confirm_lease(now)?;
        if decision.tier < minimum {
            return Err(DenyReason::InsufficientTier);
        }
        Ok(decision)
    }
}

/// Enrolled agent plus the capture, input, codec, and tray boundaries.
pub struct AgentRuntime<C, I, P, O> {
    agent: Agent,
    org_name: Option<String>,
    capture: C,
    input: I,
    codec: P,
    tray: O,
}

impl<C, I, P, O> AgentRuntime<C, I, P, O>
where
    C: ScreenCaptureBackend,
    I: InputInjector,
    P: VideoCodecPlugin,
    O: TrayObserver,
{
    pub fn boot(
        device_secret: &[u8; 32],
        enrollment_key: enki_proto::VerifyingKey,
        pin: KeyPin,
        capture: C,
        input: I,
        codec: P,
        tray: O,
    ) -> Self {
        Self {
            agent: Agent::boot(device_secret, enrollment_key, pin),
            org_name: None,
            capture,
            input,
            codec,
            tray,
        }
    }

    pub fn agent(&self) -> &Agent {
        &self.agent
    }

    pub fn capture_backend(&self) -> &C {
        &self.capture
    }

    pub fn input_backend(&self) -> &I {
        &self.input
    }

    pub fn tray(&self) -> &O {
        &self.tray
    }

    pub fn guard(&mut self) -> AgentSessionGuard<'_> {
        AgentSessionGuard {
            agent: &mut self.agent,
        }
    }

    pub fn bind_org(
        &mut self,
        token: &SignedEnrollmentToken,
        org_name: impl Into<String>,
        now: i64,
    ) -> Result<(), DenyReason> {
        self.agent.bind_enrollment(token, now)?;
        self.org_name = Some(org_name.into());
        Ok(())
    }

    pub fn present_lease(
        &mut self,
        signed: &SignedLease,
        now: i64,
        mode: AccessMode,
    ) -> Result<LeaseDecision, DenyReason> {
        self.agent.present_lease(signed, now, mode)
    }

    /// Dial a pinned loopback peer. Unenrolled agents fail before the socket opens.
    pub async fn dial(
        &self,
        addr: LoopbackAddr,
        identity: &CertifiedIdentity,
        server: &ServerPin,
    ) -> Result<ClientStream, SessionError> {
        if !self.agent.is_enrolled() {
            return Err(SessionError::Denied(DenyReason::Unenrolled));
        }
        ClientStream::connect(addr, identity, server)
            .await
            .map_err(SessionError::Transport)
    }

    pub fn publish_tray(&mut self, now: i64) -> Result<(), SessionError> {
        let decision = self
            .guard()
            .authorize_tier(TRAY_TIER, now)
            .map_err(SessionError::Denied)?;
        let org_name = self.org_name.clone().ok_or(SessionError::MissingOrgName)?;
        let snapshot = TraySnapshot::new(org_name, decision.tier, decision.expires_at);
        self.tray.observe(&snapshot);
        Ok(())
    }

    pub fn capture_screen(&mut self, now: i64) -> Result<CapturedFrame, SessionError> {
        self.guard()
            .authorize_capability(enki_proto::Capability::Screen, SCREEN_TIER, now)
            .map_err(SessionError::Denied)?;
        self.capture.capture_frame().map_err(SessionError::Capture)
    }

    pub fn inject_input(&mut self, event: &InputEvent, now: i64) -> Result<(), SessionError> {
        self.guard()
            .authorize_capability(enki_proto::Capability::Input, INPUT_TIER, now)
            .map_err(SessionError::Denied)?;
        self.input.inject(event).map_err(SessionError::Input)
    }

    pub fn capture_and_encode(&mut self, now: i64) -> Result<EncodedAccessUnit, SessionError> {
        self.guard()
            .authorize_capability(enki_proto::Capability::Screen, ENCODE_TIER, now)
            .map_err(SessionError::Denied)?;
        let frame = self
            .capture
            .capture_frame()
            .map_err(SessionError::Capture)?;
        self.codec.encode(&frame).map_err(SessionError::Codec)
    }
}
