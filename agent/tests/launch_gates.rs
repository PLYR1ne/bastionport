use enki_agent::{Agent, KeyPin, SealError, UpdateError};
use enki_proto::{
    open_recording, sign_root, sign_targets, target_digest, target_matches, RecordingSecretKey,
    RootMetadata, SigningKey, TargetEntry, TargetsMetadata,
};

const LEASE_SEED: [u8; 32] = [11u8; 32];
const ENROLL_SEED: [u8; 32] = [22u8; 32];
const DEVICE_SEED: [u8; 32] = [33u8; 32];
const ORG_RECORDING: [u8; 32] = [71u8; 32];
const EPHEMERAL: [u8; 32] = [72u8; 32];

fn signing_keys(seeds: &[u8]) -> Vec<SigningKey> {
    seeds
        .iter()
        .map(|seed| SigningKey::from_bytes(&[*seed; 32]))
        .collect()
}

fn public_keys(signing: &[SigningKey]) -> Vec<[u8; 32]> {
    signing
        .iter()
        .map(|key| key.verifying_key().to_bytes())
        .collect()
}

fn root(version: u64, overlap_floor: u64, keys: Vec<[u8; 32]>, expires_at: i64) -> RootMetadata {
    RootMetadata {
        version,
        issued_at: 1_000,
        expires_at,
        overlap_floor,
        threshold: 2,
        keys,
    }
}

fn boot() -> Agent {
    let lease = SigningKey::from_bytes(&LEASE_SEED);
    let enroll = SigningKey::from_bytes(&ENROLL_SEED);
    Agent::boot(
        &DEVICE_SEED,
        enroll.verifying_key(),
        KeyPin {
            org_id: enki_proto::OrgId::new("acme").unwrap(),
            verifying_key: lease.verifying_key(),
        },
    )
}

fn enroll(agent: &mut Agent, now: i64) {
    let enroll = SigningKey::from_bytes(&ENROLL_SEED);
    let claims = enki_proto::EnrollmentClaims {
        token_id: enki_proto::TokenId::new("enr-1").unwrap(),
        org_id: enki_proto::OrgId::new("acme").unwrap(),
        device_id: enki_proto::DeviceId::new("device-1").unwrap(),
        device_public_key: agent.device_public_key(),
        generation: 1,
        issued_at: now,
        expires_at: now + 50_000,
    };
    let token = enki_proto::sign_enrollment(&enroll, &claims);
    agent.bind_enrollment(&token, now).unwrap();
}

#[test]
fn unenrolled_agent_does_not_seal_and_the_org_key_opens_a_sealed_chunk() {
    let mut agent = boot();
    let org = RecordingSecretKey::from_seed(ORG_RECORDING);
    let session = enki_proto::RendezvousId::new("sess-1").unwrap();
    let marker = b"launch-gate-recording";
    assert_eq!(
        agent.seal_recording_chunk(&org.public_key(), &session, 0, marker, &EPHEMERAL),
        Err(SealError::Unenrolled)
    );

    enroll(&mut agent, 1_000);
    let sealed = agent
        .seal_recording_chunk(&org.public_key(), &session, 1, marker, &EPHEMERAL)
        .unwrap();
    let opened = open_recording(&org, &sealed.to_opaque_bytes()).unwrap();
    assert_eq!(opened.plaintext, marker);
    assert_eq!(opened.header.chunk_index, 1);

    let wrong = RecordingSecretKey::from_seed([73u8; 32]);
    assert_eq!(
        wrong.open_opaque_bytes(&sealed.to_opaque_bytes()),
        Err(enki_proto::RecordingError::Authentication)
    );
    let mut tampered = sealed.to_opaque_bytes();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert_eq!(
        open_recording(&org, &tampered),
        Err(enki_proto::RecordingError::Authentication)
    );
}

#[test]
fn root_update_rejects_rollback_expiry_and_a_missed_overlap() {
    let mut agent = boot();
    let now = 2_000;
    let v1_keys = signing_keys(&[41, 42, 43]);
    let v1 = sign_root(&root(1, 1, public_keys(&v1_keys), 9_000), &v1_keys[..2]).unwrap();
    agent.pin_update_root(&v1, now).unwrap();
    assert_eq!(
        agent.pin_update_root(&v1, now),
        Err(UpdateError::AlreadyPinned)
    );

    let v2_keys = signing_keys(&[51, 52, 53]);
    let mut rotation_signers = v1_keys[..2].to_vec();
    rotation_signers.extend(v2_keys[..2].iter().cloned());
    let v2 = sign_root(&root(2, 1, public_keys(&v2_keys), 9_000), &rotation_signers).unwrap();
    agent.verify_root_update(&v2, now).unwrap();
    assert_eq!(agent.pinned_root_version(), Some(2));

    assert_eq!(
        agent.verify_root_update(&v2, now),
        Err(UpdateError::Rollback)
    );
    assert_eq!(
        agent.verify_root_update(&v1, now),
        Err(UpdateError::Rollback)
    );
    assert_eq!(agent.pinned_root_version(), Some(2));

    let expired = sign_root(
        &root(3, 2, public_keys(&signing_keys(&[61, 62, 63])), now),
        &{
            let mut signers = v2_keys[..2].to_vec();
            let next = signing_keys(&[61, 62, 63]);
            signers.extend(next[..2].iter().cloned());
            signers
        },
    )
    .unwrap();
    assert_eq!(
        agent.verify_root_update(&expired, now),
        Err(UpdateError::Expired)
    );
    assert_eq!(agent.pinned_root_version(), Some(2));

    let v4_keys = signing_keys(&[71, 72, 73]);
    let mut skip_signers = v2_keys[..2].to_vec();
    skip_signers.extend(v4_keys[..2].iter().cloned());
    let skipped = sign_root(&root(4, 3, public_keys(&v4_keys), 9_000), &skip_signers).unwrap();
    assert_eq!(
        agent.verify_root_update(&skipped, now),
        Err(UpdateError::MustReenroll)
    );
    assert_eq!(agent.pinned_root_version(), Some(2));

    let only_one_old_key = sign_root(&root(3, 2, public_keys(&v4_keys), 9_000), &{
        let mut signers = vec![v2_keys[0].clone()];
        signers.extend(v4_keys[..2].iter().cloned());
        signers
    })
    .unwrap();
    assert_eq!(
        agent.verify_root_update(&only_one_old_key, now),
        Err(UpdateError::ThresholdNotMet)
    );
}

#[test]
fn targets_are_monotonic_and_fail_closed_on_expiry() {
    let mut agent = boot();
    let now = 2_000;
    let root_keys = signing_keys(&[41, 42, 43]);
    let pinned = sign_root(&root(1, 1, public_keys(&root_keys), 9_000), &root_keys[..2]).unwrap();
    agent.pin_update_root(&pinned, now).unwrap();

    let payload = b"enki-agent-update-v1";
    let entry = TargetEntry {
        name: "agent".to_string(),
        length: payload.len() as u64,
        sha256: target_digest(payload),
    };
    let targets = TargetsMetadata {
        version: 1,
        issued_at: 1_000,
        expires_at: 9_000,
        root_version: 1,
        targets: vec![entry.clone()],
    };
    let signed = sign_targets(&targets, &root_keys[..2]).unwrap();
    let accepted = agent.verify_targets_update(&signed, now).unwrap();
    assert!(target_matches(&accepted.targets[0], payload));
    assert_eq!(
        agent.verify_targets_update(&signed, now),
        Err(UpdateError::Rollback)
    );

    let expired = TargetsMetadata {
        version: 2,
        issued_at: 1_000,
        expires_at: now,
        root_version: 1,
        targets: vec![entry],
    };
    let signed_expired = sign_targets(&expired, &root_keys[..2]).unwrap();
    assert_eq!(
        agent.verify_targets_update(&signed_expired, now),
        Err(UpdateError::Expired)
    );
    assert_eq!(agent.pinned_targets_version(), Some(1));
}
