//! Air-gapped lifecycle across proto, agent, relay, server, and guardian.
//!
//! Postgres migrations are the system of record for the local issuer. This test
//! drives the in-memory store that mirrors those migrations. It does not open a
//! database session.

use std::cell::RefCell;
use std::rc::Rc;

use enki_agent::{AccessMode, Agent, DenyReason, KeyPin, UpdateError, MAX_CLOCK_SKEW_SECS};
use enki_guardian::check_repository;
use enki_proto::{
    open_recording, sign_root, sign_targets, target_digest, target_matches, Capability,
    Credentials, DeviceId, EnrollmentClaims, IdentityProvider, OpaquePayload, OrgId,
    RecordingSecretKey, RendezvousId, RootMetadata, Scope, SignedEnrollmentToken, SigningKey,
    TargetEntry, TargetsMetadata, Tier, TokenId,
};
use enki_relay::{LimitKind, LimitPolicy, OrgRateLimiter, RelayError, SessionBroker};
use enki_server::{
    migrations, EnrollmentRequest, LeaseRequest, LocalControlPlane, MemoryStore, RecordingArchive,
};

const LEASE_SEED: [u8; 32] = [4u8; 32];
const ENROLL_SEED: [u8; 32] = [5u8; 32];
const DEVICE_SEED: [u8; 32] = [6u8; 32];
const ORG_RECORDING: [u8; 32] = [17u8; 32];
const EPHEMERAL: [u8; 32] = [18u8; 32];
const NOW: i64 = 1_700_000_000;
const MARKER: &[u8] = b"ENKI-AIRGAP-RECORDING-MARKER";

fn org() -> OrgId {
    OrgId::new("acme").unwrap()
}

fn device() -> DeviceId {
    DeviceId::new("device-1").unwrap()
}

fn root_keys(seeds: &[u8]) -> Vec<SigningKey> {
    seeds
        .iter()
        .map(|seed| SigningKey::from_bytes(&[*seed; 32]))
        .collect()
}

fn publics(keys: &[SigningKey]) -> Vec<[u8; 32]> {
    keys.iter()
        .map(|key| key.verifying_key().to_bytes())
        .collect()
}

fn root(version: u64, overlap_floor: u64, keys: Vec<[u8; 32]>) -> RootMetadata {
    RootMetadata {
        version,
        issued_at: 1_000,
        expires_at: NOW + 100_000,
        overlap_floor,
        threshold: 2,
        keys,
    }
}

#[test]
fn air_gapped_lifecycle_covers_enrollment_lease_relay_recording_and_updates() {
    let sql = migrations();
    assert!(sql[0].contains("CREATE TABLE sessions"));
    assert!(sql[1].contains("recording_envelopes"));
    assert!(sql[1].contains("BYTEA"));
    assert!(!sql[1].to_ascii_lowercase().contains("plaintext"));

    let mut plane =
        LocalControlPlane::<Rc<RefCell<MemoryStore>>>::bootstrap(&LEASE_SEED, &ENROLL_SEED)
            .unwrap();
    assert_ne!(
        plane.lease_public_key().to_bytes(),
        plane.enrollment_public_key().to_bytes()
    );
    plane.set_time(NOW);
    plane.create_org(org(), "Acme", NOW).unwrap();
    plane
        .create_account_with_roles(org(), "ada", "correct horse", &["admin"])
        .unwrap();

    let mut agent = Agent::boot(
        &DEVICE_SEED,
        plane.enrollment_public_key(),
        KeyPin {
            org_id: org(),
            verifying_key: plane.lease_public_key(),
        },
    );

    let early = plane
        .issue_lease(LeaseRequest {
            org_id: org(),
            device_id: device(),
            tier: Tier::T3,
            scope: Scope::new([Capability::Input, Capability::Screen]),
            generation: 1,
            ttl_secs: 100,
        })
        .unwrap();
    assert_eq!(agent.access_screen(NOW), Err(DenyReason::Unenrolled));
    assert_eq!(agent.access_input(NOW), Err(DenyReason::Unenrolled));
    assert_eq!(
        agent.present_lease(&early, NOW, AccessMode::Online),
        Err(DenyReason::Unenrolled)
    );

    assert_eq!(plane.enrollment_issued(), 0);
    let credentials = Credentials {
        org_id: org(),
        username: "ada".to_string(),
        password: "correct horse".to_string(),
        now: NOW,
    };
    let session = IdentityProvider::authenticate(&mut plane, &credentials).unwrap();
    let resolved = IdentityProvider::resolve_org(&plane, &session).unwrap();
    assert_eq!(resolved.roles, ["admin"]);
    assert_eq!(resolved.org_id, org());
    assert_eq!(plane.enrollment_issued(), 0);

    let forged = SignedEnrollmentToken {
        claims: EnrollmentClaims {
            token_id: TokenId::new(session.session_id.as_str()).unwrap(),
            org_id: org(),
            device_id: device(),
            device_public_key: agent.device_public_key(),
            generation: 1,
            issued_at: NOW,
            expires_at: NOW + 10_000,
        },
        signature: [0u8; 64],
    };
    assert!(plane.verify_enrollment(&forged).is_err());
    let resigned =
        enki_proto::sign_enrollment(&SigningKey::from_bytes(&LEASE_SEED), &forged.claims);
    assert!(plane.verify_enrollment(&resigned).is_err());

    let token = plane
        .issue_enrollment(EnrollmentRequest {
            org_id: org(),
            device_id: device(),
            device_public_key: agent.device_public_key(),
            ttl_secs: 50_000,
            generation: 1,
        })
        .unwrap();
    assert!(token.claims.token_id.as_str().starts_with("enr-"));
    assert!(session.session_id.as_str().starts_with("sess-"));
    agent.bind_enrollment(&token, NOW).unwrap();
    IdentityProvider::revoke(&mut plane, &session.session_id).unwrap();
    assert!(IdentityProvider::resolve_org(&plane, &session).is_err());
    assert!(plane.verify_enrollment(&token).is_ok());

    assert_eq!(MAX_CLOCK_SKEW_SECS, 30);
    let decision = agent
        .present_lease(&early, NOW, AccessMode::Online)
        .unwrap();
    assert_eq!(decision.tier, Tier::T3);
    assert!(agent.access_screen(NOW + 99).is_ok());
    assert!(agent.access_input(NOW + 99).is_ok());
    assert_eq!(agent.access_screen(NOW + 100), Err(DenyReason::Expired));
    assert_eq!(
        agent.access_screen(NOW + 99),
        Err(DenyReason::BackwardClock)
    );

    plane.set_time(NOW + 100);
    let too_far = enki_proto::sign_lease(
        &SigningKey::from_bytes(&LEASE_SEED),
        &enki_proto::Lease {
            org_id: org(),
            lease_id: enki_proto::LeaseId::new("lease-skew").unwrap(),
            device_id: device(),
            tier: Tier::T1,
            scope: Scope::new([Capability::Screen]),
            generation: 2,
            issued_at: NOW + 100 + MAX_CLOCK_SKEW_SECS + 1,
            expires_at: NOW + 10_000,
        },
    );
    assert_eq!(
        agent.present_lease(&too_far, NOW + 100, AccessMode::Online),
        Err(DenyReason::ClockSkew)
    );

    let held = plane
        .issue_lease(LeaseRequest {
            org_id: org(),
            device_id: device(),
            tier: Tier::T1,
            scope: Scope::new([Capability::Input, Capability::Screen]),
            generation: 2,
            ttl_secs: 5_000,
        })
        .unwrap();
    agent
        .present_lease(&held, NOW + 100, AccessMode::Online)
        .unwrap();
    assert_eq!(agent.effective_tier(), Some(Tier::T1));

    plane.set_time(NOW + 101);
    let raised = plane
        .issue_lease(LeaseRequest {
            org_id: org(),
            device_id: device(),
            tier: Tier::T3,
            scope: Scope::new([Capability::Input, Capability::Screen]),
            generation: 3,
            ttl_secs: 5_000,
        })
        .unwrap();
    assert_eq!(
        agent.present_lease(&raised, NOW + 101, AccessMode::Offline),
        Err(DenyReason::OfflineEscalation)
    );
    assert_eq!(agent.effective_tier(), Some(Tier::T1));

    let org_key = RecordingSecretKey::from_seed(ORG_RECORDING);
    let session_id = RendezvousId::new("sess-rec").unwrap();
    let sealed = agent
        .seal_recording_chunk(&org_key.public_key(), &session_id, 0, MARKER, &EPHEMERAL)
        .unwrap();
    let opaque = sealed.to_opaque_bytes();
    assert!(!opaque.windows(MARKER.len()).any(|window| window == MARKER));

    let metadata = enki_proto::RoutingMetadata {
        org_id: org(),
        session_id: session_id.clone(),
        source: device(),
        destination: DeviceId::new("archive-1").unwrap(),
    };
    let policy = LimitPolicy::new(4, 1, 3_600).unwrap();
    let mut broker = SessionBroker::new(OrgRateLimiter::new(policy));
    broker.open_rendezvous(&metadata, NOW + 200).unwrap();
    let payload = OpaquePayload::new(opaque.clone());
    broker
        .forward_frame(&metadata, &payload, NOW + 200)
        .unwrap();
    assert_eq!(
        broker.forward_frame(&metadata, &payload, NOW + 201),
        Err(RelayError::RateLimited(LimitKind::Connection))
    );
    assert_eq!(broker.forwarded_frames(), 1);
    assert_eq!(broker.stored_payload_bytes(), 0);
    assert!(!format!("{broker:?}").contains("AIRGAP-RECORDING-MARKER"));

    let mut archive = RecordingArchive::default();
    archive
        .store(org(), session_id.clone(), opaque.clone())
        .unwrap();
    let stored = archive.get(0).unwrap();
    assert_eq!(stored.ciphertext, opaque);
    assert!(!stored
        .ciphertext
        .windows(MARKER.len())
        .any(|window| window == MARKER));
    assert!(!format!("{archive:?}").contains("AIRGAP-RECORDING-MARKER"));
    let opened = open_recording(&org_key, &stored.ciphertext).unwrap();
    assert_eq!(opened.plaintext, MARKER);
    assert_eq!(opened.header.session_id, session_id);
    let wrong = RecordingSecretKey::from_seed([19u8; 32]);
    assert!(wrong.open_opaque_bytes(&stored.ciphertext).is_err());
    let mut tampered = stored.ciphertext.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x3c;
    assert!(open_recording(&org_key, &tampered).is_err());

    let v1_keys = root_keys(&[41, 42, 43]);
    let v1 = sign_root(&root(1, 1, publics(&v1_keys)), &v1_keys[..2]).unwrap();
    agent.pin_update_root(&v1, NOW + 200).unwrap();
    let v2_keys = root_keys(&[51, 52, 53]);
    let mut rotation = v1_keys[..2].to_vec();
    rotation.extend(v2_keys[..2].iter().cloned());
    let v2 = sign_root(&root(2, 1, publics(&v2_keys)), &rotation).unwrap();
    agent.verify_root_update(&v2, NOW + 200).unwrap();
    assert_eq!(agent.pinned_root_version(), Some(2));
    assert_eq!(
        agent.verify_root_update(&v1, NOW + 201),
        Err(UpdateError::Rollback)
    );
    assert_eq!(
        agent.verify_root_update(&v2, NOW + 202),
        Err(UpdateError::Rollback)
    );

    let payload_bytes = b"enki-agent-update";
    let entry = TargetEntry {
        name: "agent".to_string(),
        length: payload_bytes.len() as u64,
        sha256: target_digest(payload_bytes),
    };
    let targets = sign_targets(
        &TargetsMetadata {
            version: 1,
            issued_at: 1_000,
            expires_at: NOW + 100_000,
            root_version: 2,
            targets: vec![entry],
        },
        &v2_keys[..2],
    )
    .unwrap();
    let accepted = agent.verify_targets_update(&targets, NOW + 203).unwrap();
    assert!(target_matches(&accepted.targets[0], payload_bytes));
    assert_eq!(
        agent.verify_targets_update(&targets, NOW + 204),
        Err(UpdateError::Rollback)
    );

    let v4_keys = root_keys(&[81, 82, 83]);
    let mut skip = v2_keys[..2].to_vec();
    skip.extend(v4_keys[..2].iter().cloned());
    let missed = sign_root(&root(4, 3, publics(&v4_keys)), &skip).unwrap();
    assert_eq!(
        agent.verify_root_update(&missed, NOW + 205),
        Err(UpdateError::MustReenroll)
    );
    assert_eq!(agent.pinned_root_version(), Some(2));

    let report = check_repository(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
        .expect("guardian read");
    assert!(
        report.is_clean(),
        "guardian findings: {:?}",
        report.findings
    );
}
