use enki_agent::{
    AccessMode, AgentRuntime, CaptureError, CapturedFrame, DenyReason, HeadlessCapture,
    HeadlessInjector, InputEvent, InputKind, KeyPin, RecordingTray, ScreenCaptureBackend,
    SessionError, UncompressedPlugin, ENCODE_TIER, INPUT_TIER, SCREEN_TIER,
};
use enki_proto::{
    sign_enrollment, sign_lease, Capability, DeviceId, EnrollmentClaims, Lease, LeaseId, OrgId,
    Scope, SigningKey, Tier, TokenId,
};

const LEASE_SEED: [u8; 32] = [11u8; 32];
const ENROLL_SEED: [u8; 32] = [22u8; 32];
const DEVICE_SEED: [u8; 32] = [33u8; 32];

struct CountingCapture {
    calls: u64,
}

impl ScreenCaptureBackend for CountingCapture {
    fn capture_frame(&mut self) -> Result<CapturedFrame, CaptureError> {
        self.calls += 1;
        Ok(CapturedFrame {
            width: 1,
            height: 1,
            pixels: b"pixels".to_vec(),
        })
    }
}

fn org() -> OrgId {
    OrgId::new("acme").unwrap()
}

fn device() -> DeviceId {
    DeviceId::new("device-1").unwrap()
}

fn runtime(
    capture: CountingCapture,
) -> (
    AgentRuntime<CountingCapture, HeadlessInjector, UncompressedPlugin, RecordingTray>,
    SigningKey,
    SigningKey,
) {
    let lease_key = SigningKey::from_bytes(&LEASE_SEED);
    let enroll_key = SigningKey::from_bytes(&ENROLL_SEED);
    let runtime = AgentRuntime::boot(
        &DEVICE_SEED,
        enroll_key.verifying_key(),
        KeyPin {
            org_id: org(),
            verifying_key: lease_key.verifying_key(),
        },
        capture,
        HeadlessInjector::new(),
        UncompressedPlugin::new(),
        RecordingTray::new(),
    );
    (runtime, lease_key, enroll_key)
}

fn enroll(
    runtime: &mut AgentRuntime<
        CountingCapture,
        HeadlessInjector,
        UncompressedPlugin,
        RecordingTray,
    >,
    enroll_key: &SigningKey,
    now: i64,
) {
    let token = sign_enrollment(
        enroll_key,
        &EnrollmentClaims {
            token_id: TokenId::new("enr-1").unwrap(),
            org_id: org(),
            device_id: device(),
            device_public_key: runtime.agent().device_public_key(),
            generation: 1,
            issued_at: now,
            expires_at: now + 10_000,
        },
    );
    runtime.bind_org(&token, "Acme", now).unwrap();
}

fn lease(
    key: &SigningKey,
    tier: Tier,
    scope: Scope,
    generation: u64,
    now: i64,
) -> enki_proto::SignedLease {
    sign_lease(
        key,
        &Lease {
            org_id: org(),
            lease_id: LeaseId::new(format!("lease-{generation}")).unwrap(),
            device_id: device(),
            tier,
            scope,
            generation,
            issued_at: now,
            expires_at: now + 1_000,
        },
    )
}

#[test]
fn capture_and_input_stay_closed_until_enrollment_and_tier_match() {
    let now = 1_000;
    let (mut runtime, lease_key, enroll_key) = runtime(CountingCapture { calls: 0 });
    assert!(matches!(
        runtime.capture_screen(now),
        Err(SessionError::Denied(DenyReason::Unenrolled))
    ));
    assert_eq!(runtime.capture_backend().calls, 0);

    enroll(&mut runtime, &enroll_key, now);
    runtime
        .present_lease(
            &lease(&lease_key, Tier::T0, Scope::empty(), 1, now),
            now,
            AccessMode::Online,
        )
        .unwrap();
    runtime.publish_tray(now).unwrap();
    let snapshot = runtime.tray().latest().unwrap();
    assert_eq!(snapshot.org_name(), "Acme");
    assert_eq!(snapshot.tier(), Tier::T0);
    assert_eq!(snapshot.expires_at(), now + 1_000);
    assert!(matches!(
        runtime.capture_screen(now),
        Err(SessionError::Denied(DenyReason::ScopeDenied))
    ));
    assert_eq!(runtime.capture_backend().calls, 0);

    runtime
        .present_lease(
            &lease(
                &lease_key,
                Tier::T1,
                Scope::new([Capability::Screen, Capability::Input]),
                2,
                now,
            ),
            now,
            AccessMode::Online,
        )
        .unwrap();
    assert_eq!(runtime.capture_screen(now).unwrap().pixels, b"pixels");
    assert_eq!(runtime.capture_backend().calls, 1);
    assert!(matches!(
        runtime.inject_input(
            &InputEvent {
                kind: InputKind::KeyDown { code: 13 },
            },
            now,
        ),
        Err(SessionError::Denied(DenyReason::InsufficientTier))
    ));
    assert!(runtime.input_backend().events().is_empty());
    assert!(matches!(
        runtime.capture_and_encode(now),
        Err(SessionError::Denied(DenyReason::InsufficientTier))
    ));
    assert_eq!(runtime.capture_backend().calls, 1);
}

#[test]
fn input_requires_t2_and_encode_requires_t3() {
    let now = 2_000;
    let (mut runtime, lease_key, enroll_key) = runtime(CountingCapture { calls: 0 });
    enroll(&mut runtime, &enroll_key, now);
    let input_lease = sign_lease(
        &lease_key,
        &Lease {
            org_id: org(),
            lease_id: LeaseId::new("lease-input").unwrap(),
            device_id: device(),
            tier: Tier::T2,
            scope: Scope::new([Capability::Screen, Capability::Input]),
            generation: 1,
            issued_at: now,
            expires_at: now + 500,
        },
    );
    runtime
        .present_lease(&input_lease, now, AccessMode::Online)
        .unwrap();
    runtime
        .inject_input(
            &InputEvent {
                kind: InputKind::PointerMove { x: 1, y: 2 },
            },
            now,
        )
        .unwrap();
    assert_eq!(runtime.input_backend().events().len(), 1);
    assert!(matches!(
        runtime.capture_and_encode(now),
        Err(SessionError::Denied(DenyReason::InsufficientTier))
    ));
    assert!(SCREEN_TIER < INPUT_TIER && INPUT_TIER < ENCODE_TIER);

    let encoded_lease = sign_lease(
        &lease_key,
        &Lease {
            org_id: org(),
            lease_id: LeaseId::new("lease-encode").unwrap(),
            device_id: device(),
            tier: Tier::T3,
            scope: Scope::new([Capability::Screen, Capability::Input]),
            generation: 2,
            issued_at: now,
            expires_at: now + 500,
        },
    );
    runtime
        .present_lease(&encoded_lease, now, AccessMode::Online)
        .unwrap();
    let encoded = runtime.capture_and_encode(now).unwrap();
    assert_eq!(encoded.codec_id, "enki-raw-v1");
    assert_eq!(encoded.bytes, b"pixels");
    runtime.publish_tray(now).unwrap();
    assert_eq!(runtime.tray().latest().unwrap().tier(), Tier::T3);
}

#[test]
fn headless_capture_does_not_require_a_display() {
    let capture = HeadlessCapture::new(CapturedFrame {
        width: 2,
        height: 2,
        pixels: vec![1, 2, 3, 4],
    });
    let mut capture = capture;
    assert_eq!(capture.capture_frame().unwrap().pixels, vec![1, 2, 3, 4]);
    assert_eq!(capture.captures(), 1);
}
