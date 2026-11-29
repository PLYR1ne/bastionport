use std::time::Duration;

use enki_proto::{
    bind_loopback, CertifiedIdentity, ClientPinSet, DeviceId, FrameKind, OpaquePayload, OrgId,
    RendezvousId, RoutingMetadata, ServerPin, TransportError, WireFrame,
};
use rcgen::{CertificateParams, KeyPair};

fn identity(name: &str) -> CertifiedIdentity {
    let key = KeyPair::generate().expect("key");
    let params = CertificateParams::new(vec![name.to_string()]).expect("name");
    let cert = params.self_signed(&key).expect("cert");
    CertifiedIdentity::from_der(cert.der().as_ref().to_vec(), key.serialize_der())
        .expect("identity")
}

fn metadata() -> RoutingMetadata {
    RoutingMetadata {
        org_id: OrgId::new("acme").unwrap(),
        session_id: RendezvousId::new("sess-1").unwrap(),
        source: DeviceId::new("src-1").unwrap(),
        destination: DeviceId::new("dst-1").unwrap(),
    }
}

fn fail_closed(error: &TransportError) -> bool {
    matches!(
        error,
        TransportError::PinMismatch | TransportError::NameMismatch | TransportError::Handshake(_)
    )
}

fn frame(bytes: &[u8]) -> WireFrame {
    WireFrame {
        kind: FrameKind::Data,
        metadata: metadata(),
        payload: OpaquePayload::new(bytes.to_vec()),
    }
}

#[test]
fn empty_client_pin_set_is_rejected() {
    assert_eq!(
        ClientPinSet::new(Vec::new()).err(),
        Some(TransportError::Unpinned)
    );
}

#[test]
fn frame_round_trip_keeps_the_payload_opaque() {
    let original = frame(b"UNIQUE-FRAME-PLAINTEXT-7f3a");
    let encoded = original.encode().unwrap();
    let decoded = WireFrame::decode(&encoded).unwrap();
    assert_eq!(decoded, original);
    let rendered = format!("{decoded:?}");
    assert!(!rendered.contains("UNIQUE-FRAME-PLAINTEXT-7f3a"));
}

#[tokio::test]
async fn pinned_loopback_exchanges_a_frame_and_rejects_a_mismatch() {
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let server = identity("server.enki");
        let client = identity("client.enki");
        let stranger = identity("stranger.enki");
        let server_pin = ServerPin::new("server.enki", server.spki()).unwrap();
        let clients = ClientPinSet::only(client.spki());
        let (listener, addr) = bind_loopback().await.unwrap();
        let server_for_later = server.clone();

        let accept = tokio::spawn(async move {
            let mut stream = listener.accept_pinned(&server, &clients).await.unwrap();
            let incoming = stream.read_frame().await.unwrap();
            stream.write_frame(&incoming).await.unwrap();
        });

        let mut dialed = enki_proto::ClientStream::connect(addr, &client, &server_pin)
            .await
            .unwrap();
        let sent = frame(b"opaque-frame");
        dialed.write_frame(&sent).await.unwrap();
        let received = dialed.read_frame().await.unwrap();
        assert_eq!(received, sent);
        accept.await.unwrap();

        let (listener, addr) = bind_loopback().await.unwrap();
        let wrong_pin = ServerPin::new("server.enki", stranger.spki()).unwrap();
        let server_for_accept = server_for_later.clone();
        let accept_clients = ClientPinSet::only(client.spki());
        let accept = tokio::spawn(async move {
            listener
                .accept_pinned(&server_for_accept, &accept_clients)
                .await
        });
        let mismatch = enki_proto::ClientStream::connect(addr, &client, &wrong_pin)
            .await
            .expect_err("mismatched server pin");
        assert_eq!(mismatch, TransportError::PinMismatch);
        let server_side = accept.await.unwrap().expect_err("server must fail closed");
        assert!(fail_closed(&server_side), "{server_side:?}");

        let (listener, addr) = bind_loopback().await.unwrap();
        let accept_clients = ClientPinSet::only(stranger.spki());
        let server_for_accept = server_for_later;
        let accept = tokio::spawn(async move {
            listener
                .accept_pinned(&server_for_accept, &accept_clients)
                .await
        });
        let client_for_dial = client.clone();
        let dial = tokio::spawn(async move {
            enki_proto::ClientStream::connect(addr, &client_for_dial, &server_pin).await
        });
        let server_side = accept
            .await
            .unwrap()
            .expect_err("server must reject the client");
        assert_eq!(server_side, TransportError::PinMismatch);
        let client_side = dial.await.unwrap();
        if let Err(error) = client_side {
            assert!(fail_closed(&error), "{error:?}");
        }
    })
    .await;
    result.expect("loopback mTLS timed out");
}
