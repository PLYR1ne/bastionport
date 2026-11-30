use std::cell::RefCell;
use std::rc::Rc;

use enki_agent::{AccessMode, Agent, DenyReason, KeyPin};
use enki_proto::{
    AuthenticatedSession, Capability, Credentials, DeviceId, EnrollmentClaims, IdentityError,
    IdentityProvider, OrgId, Scope, SignedEnrollmentToken, SigningKey, Tier, TokenId,
};
use enki_server::{
    migration_sql, EnrollmentRequest, LeaseIssueError, LeaseRequest, LocalControlPlane,
    MemoryStore, PlaneError,
};

const LEASE_SEED: [u8; 32] = [4u8; 32];
const ENROLL_SEED: [u8; 32] = [5u8; 32];
const DEVICE_SEED: [u8; 32] = [6u8; 32];

fn org() -> OrgId {
    OrgId::new("acme").unwrap()
}

fn plane() -> LocalControlPlane<Rc<RefCell<MemoryStore>>> {
    let mut plane = LocalControlPlane::bootstrap(&LEASE_SEED, &ENROLL_SEED).unwrap();
    plane.set_time(1_000);
    plane.create_org(org(), "Acme", 1_000).unwrap();
    plane.create_account(org(), "ada", "correct horse").unwrap();
    plane
}

fn creds(password: &str, now: i64) -> Credentials {
    Credentials {
        org_id: org(),
        username: "ada".to_string(),
        password: password.to_string(),
        now,
    }
}

#[test]
fn migrations_describe_the_postgres_system_of_record() {
    let sql = migration_sql();
    for table in [
        "orgs",
        "accounts",
        "sessions",
        "enrollment_tokens",
        "leases",
        "revocation_floors",
    ] {
        assert!(sql.contains(table), "missing {table}");
    }
    assert!(sql.contains("BYTEA"));
    assert!(sql.contains("REFERENCES orgs"));
    assert!(!sql.to_ascii_lowercase().contains("dblink"));
    assert!(!sql.to_ascii_lowercase().contains("create extension"));
}

#[test]
fn identical_signing_seeds_are_rejected() {
    match LocalControlPlane::bootstrap(&[9u8; 32], &[9u8; 32]) {
        Err(error) => assert_eq!(error, PlaneError::KeysMustDiffer),
        Ok(_) => panic!("identical seeds must be rejected"),
    }
}

#[test]
fn local_identity_authenticates_resolves_and_revokes() {
    let mut plane = plane();
    let bad = creds("nope", 1_000);
    assert_eq!(
        IdentityProvider::authenticate(&mut plane, &bad),
        Err(IdentityError::BadCredentials)
    );
    let unknown = Credentials {
        username: "grace".to_string(),
        ..creds("correct horse", 1_000)
    };
    assert_eq!(
        IdentityProvider::authenticate(&mut plane, &unknown),
        Err(IdentityError::BadCredentials)
    );

    let session = authenticate_via_trait(&mut plane, &creds("correct horse", 1_000));
    let resolved = IdentityProvider::resolve_org(&plane, &session).unwrap();
    assert_eq!(resolved.org_id, org());
    assert_eq!(resolved.username, "ada");
    assert_eq!(resolved.roles, ["member"]);

    IdentityProvider::revoke(&mut plane, &session.session_id).unwrap();
    assert_eq!(
        IdentityProvider::resolve_org(&plane, &session),
        Err(IdentityError::Revoked)
    );

    plane.set_session_ttl_secs(10);
    let short = authenticate_via_trait(&mut plane, &creds("correct horse", 2_000));
    plane.set_time(2_010);
    assert_eq!(
        IdentityProvider::resolve_org(&plane, &short),
        Err(IdentityError::Expired)
    );
}

fn authenticate_via_trait(
    idp: &mut dyn IdentityProvider,
    credentials: &Credentials,
) -> AuthenticatedSession {
    let session = idp.authenticate(credentials).unwrap();
    let resolved = idp.resolve_org(&session).unwrap();
    assert_eq!(resolved.org_id, credentials.org_id);
    session
}

#[test]
fn enrollment_is_isolated_from_the_identity_provider() {
    let mut plane = plane();
    assert_eq!(plane.enrollment_issued(), 0);
    let session = authenticate_via_trait(&mut plane, &creds("correct horse", 1_000));
    assert_eq!(plane.enrollment_issued(), 0);

    let device = SigningKey::from_bytes(&DEVICE_SEED);
    let forged = SignedEnrollmentToken {
        claims: EnrollmentClaims {
            token_id: TokenId::new(session.session_id.as_str()).unwrap(),
            org_id: org(),
            device_id: DeviceId::new("device-1").unwrap(),
            device_public_key: device.verifying_key().to_bytes(),
            generation: 1,
            issued_at: 1_000,
            expires_at: 5_000,
        },
        signature: [0u8; 64],
    };
    assert!(plane.verify_enrollment(&forged).is_err());

    let lease_key = SigningKey::from_bytes(&LEASE_SEED);
    let resigned = enki_proto::sign_enrollment(&lease_key, &forged.claims);
    assert!(plane.verify_enrollment(&resigned).is_err());

    let token = plane
        .issue_enrollment(EnrollmentRequest {
            org_id: org(),
            device_id: DeviceId::new("device-1").unwrap(),
            device_public_key: device.verifying_key().to_bytes(),
            ttl_secs: 4_000,
            generation: 1,
        })
        .unwrap();
    assert!(token.claims.token_id.as_str().starts_with("enr-"));
    assert!(session.session_id.as_str().starts_with("sess-"));
    assert_eq!(plane.enrollment_issued(), 1);
    assert!(plane.verify_enrollment(&token).is_ok());

    let mut swapped = token.clone();
    swapped.claims.device_public_key = [8u8; 32];
    assert!(plane.verify_enrollment(&swapped).is_err());

    IdentityProvider::revoke(&mut plane, &session.session_id).unwrap();
    assert!(plane.verify_enrollment(&token).is_ok());
    assert!(IdentityProvider::resolve_org(&plane, &session).is_err());
}

#[test]
fn control_plane_lease_verifies_on_the_agent_until_revoked() {
    let mut plane = plane();
    let device_key = SigningKey::from_bytes(&DEVICE_SEED);
    let device_id = DeviceId::new("device-1").unwrap();
    let token = plane
        .issue_enrollment(EnrollmentRequest {
            org_id: org(),
            device_id: device_id.clone(),
            device_public_key: device_key.verifying_key().to_bytes(),
            ttl_secs: 50_000,
            generation: 1,
        })
        .unwrap();
    let signed = plane
        .issue_lease(LeaseRequest {
            org_id: org(),
            device_id: device_id.clone(),
            tier: Tier::T2,
            scope: Scope::new([Capability::Input, Capability::Screen]),
            generation: 1,
            ttl_secs: 500,
        })
        .unwrap();

    let mut agent = Agent::boot(
        &DEVICE_SEED,
        plane.enrollment_public_key(),
        KeyPin {
            org_id: org(),
            verifying_key: plane.lease_public_key(),
        },
    );
    agent.bind_enrollment(&token, 1_000).unwrap();
    agent
        .present_lease(&signed, 1_000, AccessMode::Online)
        .unwrap();
    assert!(agent.access_screen(1_000).is_ok());
    assert!(agent.access_input(1_000).is_ok());

    let revocation = plane.revoke_leases_through(&org(), &device_id, 1).unwrap();
    agent.apply_revocation(&revocation, 1_001).unwrap();
    assert_eq!(agent.access_screen(1_002), Err(DenyReason::Revoked));
    let reissue = plane.issue_lease(LeaseRequest {
        org_id: org(),
        device_id: device_id.clone(),
        tier: Tier::T1,
        scope: Scope::new([Capability::Screen]),
        generation: 1,
        ttl_secs: 500,
    });
    assert_eq!(reissue.unwrap_err(), LeaseIssueError::Revoked);

    let renewed = plane
        .issue_lease(LeaseRequest {
            org_id: org(),
            device_id,
            tier: Tier::T1,
            scope: Scope::new([Capability::Screen]),
            generation: 2,
            ttl_secs: 500,
        })
        .unwrap();
    agent
        .present_lease(&renewed, 1_003, AccessMode::Online)
        .unwrap();
    assert!(agent.access_screen(1_003).is_ok());
    assert_eq!(agent.access_input(1_003), Err(DenyReason::ScopeDenied));
}

#[test]
fn memory_store_matches_generation_uniqueness() {
    let mut plane = plane();
    let device_id = DeviceId::new("device-1").unwrap();
    let request = LeaseRequest {
        org_id: org(),
        device_id: device_id.clone(),
        tier: Tier::T0,
        scope: Scope::new([]),
        generation: 4,
        ttl_secs: 10,
    };
    plane.issue_lease(request).unwrap();
    let again = plane.issue_lease(LeaseRequest {
        org_id: org(),
        device_id,
        tier: Tier::T0,
        scope: Scope::new([]),
        generation: 4,
        ttl_secs: 10,
    });
    assert_eq!(again.unwrap_err(), LeaseIssueError::GenerationConflict);
}
