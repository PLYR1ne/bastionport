use enki_proto::{DeviceId, OpaquePayload, OrgId, RendezvousId, RoutingMetadata};
use enki_relay::{LimitKind, LimitPolicy, OrgRateLimiter, RelayError, SessionBroker};

fn org(name: &str) -> OrgId {
    OrgId::new(name).unwrap()
}

fn metadata(org_name: &str, session: &str) -> RoutingMetadata {
    RoutingMetadata {
        org_id: org(org_name),
        session_id: RendezvousId::new(session).unwrap(),
        source: DeviceId::new("src-1").unwrap(),
        destination: DeviceId::new("dst-1").unwrap(),
    }
}

fn broker() -> SessionBroker {
    let policy = LimitPolicy::new(2, 2, 60).unwrap();
    SessionBroker::new(OrgRateLimiter::new(policy))
}

#[test]
fn per_org_connection_limit_runs_before_frame_forward() {
    let mut broker = broker();
    let org_a = metadata("org-a", "sess-a");
    let org_b = metadata("org-b", "sess-b");
    broker.open_rendezvous(&org_a, 1_000).unwrap();
    broker.open_rendezvous(&org_b, 1_000).unwrap();

    let payload = OpaquePayload::new(b"UNIQUE-PAYLOAD-MARKER".to_vec());
    assert!(broker.forward_frame(&org_a, &payload, 1_000).is_ok());
    assert!(broker.forward_frame(&org_a, &payload, 1_001).is_ok());
    let denied = broker
        .forward_frame(&org_a, &payload, 1_002)
        .expect_err("third frame");
    assert_eq!(denied, RelayError::RateLimited(LimitKind::Connection));
    assert_eq!(broker.forwarded_frames(), 2);
    assert_eq!(broker.stored_payload_bytes(), 0);

    assert!(broker.forward_frame(&org_b, &payload, 1_002).is_ok());
    assert_eq!(broker.forwarded_frames(), 3);

    let rendered = format!("{broker:?}");
    assert!(!rendered.contains("UNIQUE-PAYLOAD-MARKER"));
    assert!(broker.session(&org_a.session_id).is_some());
}

#[test]
fn rendezvous_limit_is_independent_of_connection_limit() {
    let mut broker = broker();
    let first = metadata("org-a", "sess-1");
    let second = metadata("org-a", "sess-2");
    let third = metadata("org-a", "sess-3");
    broker.open_rendezvous(&first, 50).unwrap();
    broker.open_rendezvous(&second, 51).unwrap();
    let denied = broker.open_rendezvous(&third, 52).expect_err("third open");
    assert_eq!(denied, RelayError::RateLimited(LimitKind::Rendezvous));
    assert!(broker.session(&third.session_id).is_none());

    let payload = OpaquePayload::new(vec![1, 2, 3]);
    assert!(broker.forward_frame(&first, &payload, 53).is_ok());
}

#[test]
fn window_reset_allows_a_new_connection_attempt() {
    let mut broker = broker();
    let meta = metadata("org-a", "sess-a");
    broker.open_rendezvous(&meta, 0).unwrap();
    let payload = OpaquePayload::new(vec![9]);
    broker.forward_frame(&meta, &payload, 0).unwrap();
    broker.forward_frame(&meta, &payload, 1).unwrap();
    assert!(broker.forward_frame(&meta, &payload, 2).is_err());
    assert!(broker.forward_frame(&meta, &payload, 60).is_ok());
    assert_eq!(broker.forwarded_frames(), 3);
    assert_eq!(broker.stored_payload_bytes(), 0);
}
