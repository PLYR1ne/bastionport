use std::sync::{Arc, Mutex};
use std::time::Duration;

use enki_agent::{
    AccessMode, AgentRuntime, CapturedFrame, DenyReason, HeadlessCapture, HeadlessInjector, KeyPin,
    RecordingTray, SessionError, UncompressedPlugin,
};
use enki_proto::{
    bind_loopback, CertifiedIdentity, ClientPinSet, ClientStream, DeviceId, FrameKind,
    OpaquePayload, OrgId, RendezvousId, RoutingMetadata, Scope, ServerPin, SigningKey, Tier,
    TransportError, WireFrame,
};
use enki_relay::{
    serve_one, LimitKind, LimitPolicy, OrgRateLimiter, RelayError, RelayServeError, SessionBroker,
};
use enki_server::{accept_ack, EnrollmentRequest, LeaseRequest, LocalControlPlane};
use rcgen::{CertificateParams, KeyPair};

const LEASE_SEED: [u8; 32] = [11u8; 32];
const ENROLL_SEED: [u8; 32] = [22u8; 32];
const DEVICE_SEED: [u8; 32] = [33u8; 32];
const MARKER: &[u8] = b"UNIQUE-FRAME-PLAINTEXT-7f3a";

fn identity(name: &str) -> CertifiedIdentity {
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec![name.to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    CertifiedIdentity::from_der(cert.der().as_ref().to_vec(), key.serialize_der()).unwrap()
}

fn org() -> OrgId {
    OrgId::new("acme").unwrap()
}

fn device() -> DeviceId {
    DeviceId::new("device-1").unwrap()
}

fn metadata() -> RoutingMetadata {
    RoutingMetadata {
        org_id: org(),
        session_id: RendezvousId::new("sess-1").unwrap(),
        source: device(),
        destination: DeviceId::new("peer-1").unwrap(),
    }
}

fn frame(bytes: &[u8]) -> WireFrame {
    WireFrame {
        kind: FrameKind::Data,
        metadata: metadata(),
        payload: OpaquePayload::new(bytes.to_vec()),
    }
}

type Runtime = AgentRuntime<HeadlessCapture, HeadlessInjector, UncompressedPlugin, RecordingTray>;

fn enrolled_runtime() -> (Runtime, CertifiedIdentity) {
    let mut plane = LocalControlPlane::bootstrap(&LEASE_SEED, &ENROLL_SEED).unwrap();
    plane.set_time(1_000);
    plane.create_org(org(), "Acme", 1_000).unwrap();
    let device_key = SigningKey::from_bytes(&DEVICE_SEED);
    let token = plane
        .issue_enrollment(EnrollmentRequest {
            org_id: org(),
            device_id: device(),
            device_public_key: device_key.verifying_key().to_bytes(),
            ttl_secs: 50_000,
            generation: 1,
        })
        .unwrap();
    let signed = plane
        .issue_lease(LeaseRequest {
            org_id: org(),
            device_id: device(),
            tier: Tier::T3,
            scope: Scope::new([
                enki_proto::Capability::Screen,
                enki_proto::Capability::Input,
            ]),
            generation: 1,
            ttl_secs: 500,
        })
        .unwrap();
    let transport_identity = identity("client.enki");
    let mut runtime = AgentRuntime::boot(
        &DEVICE_SEED,
        plane.enrollment_public_key(),
        KeyPin {
            org_id: org(),
            verifying_key: plane.lease_public_key(),
        },
        HeadlessCapture::new(CapturedFrame {
            width: 1,
            height: 1,
            pixels: vec![9],
        }),
        HeadlessInjector::new(),
        UncompressedPlugin::new(),
        RecordingTray::new(),
    );
    runtime.bind_org(&token, "Acme", 1_000).unwrap();
    runtime
        .present_lease(&signed, 1_000, AccessMode::Online)
        .unwrap();
    (runtime, transport_identity)
}

#[tokio::test]
async fn enrolled_agent_dials_loopback_mtls_and_relay_limits_before_forward() {
    let result = tokio::time::timeout(Duration::from_secs(8), scenario()).await;
    result.expect("loopback scenario timed out").unwrap();
}

async fn scenario() -> Result<(), String> {
    let (runtime, client_identity) = enrolled_runtime();
    let server_identity = identity("server.enki");
    let relay_identity = identity("relay.enki");
    let stranger = identity("stranger.enki");
    let server_pin = ServerPin::new("server.enki", server_identity.spki()).unwrap();
    let relay_pin = ServerPin::new("relay.enki", relay_identity.spki()).unwrap();
    let clients = ClientPinSet::only(client_identity.spki());

    let unenrolled = AgentRuntime::boot(
        &DEVICE_SEED,
        SigningKey::from_bytes(&ENROLL_SEED).verifying_key(),
        KeyPin {
            org_id: org(),
            verifying_key: SigningKey::from_bytes(&LEASE_SEED).verifying_key(),
        },
        HeadlessCapture::new(CapturedFrame {
            width: 1,
            height: 1,
            pixels: vec![0],
        }),
        HeadlessInjector::new(),
        UncompressedPlugin::new(),
        RecordingTray::new(),
    );
    let dial_error = unenrolled
        .dial(
            enki_proto::LoopbackAddr::new(1),
            &client_identity,
            &server_pin,
        )
        .await;
    assert!(matches!(
        dial_error,
        Err(SessionError::Denied(DenyReason::Unenrolled))
    ));

    let (server_listener, server_addr) = bind_loopback().await.unwrap();
    let server_clients = clients.clone();
    let server_task = tokio::spawn(async move {
        accept_ack(&server_listener, &server_identity, &server_clients).await
    });
    let mut server_stream = runtime
        .dial(server_addr, &client_identity, &server_pin)
        .await
        .map_err(|error| format!("server dial: {error:?}"))?;
    server_stream
        .write_frame(&frame(b"ping"))
        .await
        .map_err(|error| format!("server write: {error:?}"))?;
    let ack = server_stream
        .read_frame()
        .await
        .map_err(|error| format!("server read: {error:?}"))?;
    assert_eq!(ack.kind, FrameKind::Ack);
    assert_eq!(ack.payload, OpaquePayload::new(b"enki-ack".to_vec()));
    server_task
        .await
        .map_err(|error| format!("server task: {error}"))?
        .map_err(|error| format!("server ack: {error}"))?;

    let policy = LimitPolicy::new(4, 1, 60).unwrap();
    let broker = Arc::new(Mutex::new(SessionBroker::new(OrgRateLimiter::new(policy))));
    let (relay_listener, relay_addr) = bind_loopback().await.unwrap();
    let relay_for_task = relay_identity.clone();
    let clients_for_task = clients.clone();
    let broker_for_task = Arc::clone(&broker);
    let relay_task = tokio::spawn(async move {
        serve_one(
            &broker_for_task,
            &relay_listener,
            &relay_for_task,
            &clients_for_task,
            1_000,
        )
        .await
    });
    let mut relay_stream = runtime
        .dial(relay_addr, &client_identity, &relay_pin)
        .await
        .map_err(|error| format!("relay dial: {error:?}"))?;
    let secret = frame(MARKER);
    relay_stream
        .write_frame(&secret)
        .await
        .map_err(|error| format!("relay write: {error:?}"))?;
    let mut peer = ClientStream::connect(relay_addr, &client_identity, &relay_pin)
        .await
        .map_err(|error| format!("peer dial: {error:?}"))?;
    let forwarded = peer
        .read_frame()
        .await
        .map_err(|error| format!("peer read: {error:?}"))?;
    assert_eq!(forwarded.payload, OpaquePayload::new(MARKER.to_vec()));
    relay_task
        .await
        .map_err(|error| format!("relay task: {error}"))?
        .map_err(|error| format!("relay serve: {error:?}"))?;
    assert_eq!(broker.lock().unwrap().forwarded_frames(), 1);
    assert_eq!(broker.lock().unwrap().stored_payload_bytes(), 0);
    assert!(!format!("{:?}", broker.lock().unwrap()).contains("UNIQUE-FRAME-PLAINTEXT-7f3a"));

    let (relay_listener, relay_addr) = bind_loopback().await.unwrap();
    let limited = Arc::new(Mutex::new(SessionBroker::new(OrgRateLimiter::new(
        LimitPolicy::new(4, 1, 60).unwrap(),
    ))));
    {
        let mut guard = limited.lock().unwrap();
        guard.open_rendezvous(&metadata(), 1_000).unwrap();
        guard
            .forward_frame(&metadata(), &OpaquePayload::new(b"first".to_vec()), 1_000)
            .unwrap();
    }
    let relay_for_task = relay_identity.clone();
    let clients_for_task = clients.clone();
    let limited_for_task = Arc::clone(&limited);
    let relay_task = tokio::spawn(async move {
        serve_one(
            &limited_for_task,
            &relay_listener,
            &relay_for_task,
            &clients_for_task,
            1_000,
        )
        .await
    });
    let mut relay_stream = ClientStream::connect(relay_addr, &client_identity, &relay_pin)
        .await
        .map_err(|error| format!("limited dial: {error:?}"))?;
    relay_stream
        .write_frame(&secret)
        .await
        .map_err(|error| format!("limited write: {error:?}"))?;
    let denied = relay_task
        .await
        .map_err(|error| format!("limited task: {error}"))?
        .expect_err("second frame must be rate limited");
    assert!(matches!(
        denied,
        RelayServeError::Relay(RelayError::RateLimited(LimitKind::Connection))
    ));
    assert_eq!(limited.lock().unwrap().forwarded_frames(), 1);
    assert_eq!(limited.lock().unwrap().stored_payload_bytes(), 0);
    let rendered = format!("{:?}", limited.lock().unwrap());
    assert!(!rendered.contains("UNIQUE-FRAME-PLAINTEXT-7f3a"));

    let (listener, addr) = bind_loopback().await.unwrap();
    let wrong = ServerPin::new("server.enki", stranger.spki()).unwrap();
    let mismatch_server = identity("server.enki");
    let mismatch_clients = clients.clone();
    let accept = tokio::spawn(async move {
        listener
            .accept_pinned(&mismatch_server, &mismatch_clients)
            .await
    });
    let mismatch = ClientStream::connect(addr, &client_identity, &wrong)
        .await
        .expect_err("mismatched server certificate");
    assert_eq!(mismatch, TransportError::PinMismatch);
    let server_side = accept
        .await
        .unwrap()
        .expect_err("listener must fail closed");
    assert!(matches!(
        server_side,
        TransportError::PinMismatch | TransportError::Handshake(_) | TransportError::NameMismatch
    ));
    Ok(())
}
