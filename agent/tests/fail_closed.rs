use enki_agent::{AccessMode, Agent, DenyReason, KeyPin, MAX_CLOCK_SKEW_SECS};
use enki_proto::{
    sign_enrollment, sign_lease, sign_revocation, Capability, DeviceId, EnrollmentClaims, Lease,
    LeaseId, OrgId, RevocationNotice, Scope, SignedLease, SigningKey, Tier, TokenId,
};

const LEASE_SEED: [u8; 32] = [11u8; 32];
const ENROLL_SEED: [u8; 32] = [22u8; 32];
const DEVICE_SEED: [u8; 32] = [33u8; 32];

fn org() -> OrgId {
    OrgId::new("acme").unwrap()
}

fn device() -> DeviceId {
    DeviceId::new("device-1").unwrap()
}

fn full_scope() -> Scope {
    Scope::new([Capability::Input, Capability::Screen])
}

fn screen_only() -> Scope {
    Scope::new([Capability::Screen])
}

struct Fixture {
    lease_key: SigningKey,
    enroll_key: SigningKey,
    agent: Agent,
}

fn boot() -> Fixture {
    let lease_key = SigningKey::from_bytes(&LEASE_SEED);
    let enroll_key = SigningKey::from_bytes(&ENROLL_SEED);
    let agent = Agent::boot(
        &DEVICE_SEED,
        enroll_key.verifying_key(),
        KeyPin {
            org_id: org(),
            verifying_key: lease_key.verifying_key(),
        },
    );
    Fixture {
        lease_key,
        enroll_key,
        agent,
    }
}

fn enroll(fixture: &mut Fixture, now: i64) {
    let claims = EnrollmentClaims {
        token_id: TokenId::new("enr-1").unwrap(),
        org_id: org(),
        device_id: device(),
        device_public_key: fixture.agent.device_public_key(),
        generation: 1,
        issued_at: now,
        expires_at: now + 100_000,
    };
    let token = sign_enrollment(&fixture.enroll_key, &claims);
    fixture.agent.bind_enrollment(&token, now).unwrap();
}

fn lease(
    key: &SigningKey,
    generation: u64,
    tier: Tier,
    scope: Scope,
    issued_at: i64,
    expires_at: i64,
) -> SignedLease {
    let body = Lease {
        org_id: org(),
        lease_id: LeaseId::new(format!("lease-{generation}")).unwrap(),
        device_id: device(),
        tier,
        scope,
        generation,
        issued_at,
        expires_at,
    };
    sign_lease(key, &body)
}

#[test]
fn clock_skew_constant_is_thirty_seconds() {
    assert_eq!(skew_secs(), 30);
}

fn skew_secs() -> i64 {
    MAX_CLOCK_SKEW_SECS
}

#[test]
fn unenrolled_agent_denies_screen_and_input() {
    let mut fixture = boot();
    let now = 1_000;
    assert_eq!(
        fixture.agent.access_screen(now),
        Err(DenyReason::Unenrolled)
    );
    assert_eq!(fixture.agent.access_input(now), Err(DenyReason::Unenrolled));

    let signed = lease(
        &fixture.lease_key,
        1,
        Tier::T3,
        full_scope(),
        now,
        now + 1_000,
    );
    assert_eq!(
        fixture
            .agent
            .present_lease(&signed, now, AccessMode::Online),
        Err(DenyReason::Unenrolled)
    );
    assert!(!fixture.agent.is_enrolled());

    let foreign = EnrollmentClaims {
        token_id: TokenId::new("enr-foreign").unwrap(),
        org_id: org(),
        device_id: device(),
        device_public_key: [7u8; 32],
        generation: 1,
        issued_at: now,
        expires_at: now + 1_000,
    };
    let foreign_token = sign_enrollment(&fixture.enroll_key, &foreign);
    assert_eq!(
        fixture.agent.bind_enrollment(&foreign_token, now),
        Err(DenyReason::DeviceKeyMismatch)
    );

    enroll(&mut fixture, now);
    assert_eq!(
        fixture.agent.access_screen(now),
        Err(DenyReason::NoActiveLease)
    );
    fixture
        .agent
        .present_lease(&signed, now, AccessMode::Online)
        .unwrap();
    assert!(fixture.agent.access_screen(now).is_ok());
    assert!(fixture.agent.access_input(now).is_ok());

    let view = lease(
        &fixture.lease_key,
        2,
        Tier::T1,
        screen_only(),
        now,
        now + 1_000,
    );
    fixture
        .agent
        .present_lease(&view, now, AccessMode::Online)
        .unwrap();
    assert!(fixture.agent.access_screen(now).is_ok());
    assert_eq!(
        fixture.agent.access_input(now),
        Err(DenyReason::ScopeDenied)
    );
}

#[test]
fn valid_lease_is_accepted_and_expired_lease_is_denied_without_grace() {
    let mut fixture = boot();
    let issued = 1_000;
    let expires = 2_000;
    enroll(&mut fixture, issued);
    let signed = lease(
        &fixture.lease_key,
        1,
        Tier::T2,
        full_scope(),
        issued,
        expires,
    );
    let decision = fixture
        .agent
        .present_lease(&signed, issued, AccessMode::Online)
        .unwrap();
    assert_eq!(decision.tier, Tier::T2);
    assert!(fixture.agent.access_screen(expires - 1).is_ok());
    assert_eq!(
        fixture.agent.access_screen(expires),
        Err(DenyReason::Expired)
    );
    assert_eq!(
        fixture.agent.access_screen(expires + MAX_CLOCK_SKEW_SECS),
        Err(DenyReason::Expired)
    );
}

#[test]
fn backward_clock_jump_is_denied_even_within_skew() {
    let mut fixture = boot();
    let now = 1_500;
    enroll(&mut fixture, now);
    let signed = lease(&fixture.lease_key, 1, Tier::T1, full_scope(), now, 9_000);
    fixture
        .agent
        .present_lease(&signed, now, AccessMode::Online)
        .unwrap();
    assert_eq!(
        fixture.agent.access_screen(now - 1),
        Err(DenyReason::BackwardClock)
    );
    assert_eq!(
        fixture.agent.access_screen(now - MAX_CLOCK_SKEW_SECS),
        Err(DenyReason::BackwardClock)
    );
    assert!(fixture.agent.access_screen(now).is_ok());
}

#[test]
fn clock_skew_above_thirty_seconds_is_denied() {
    let mut fixture = boot();
    let now = 1_000;
    enroll(&mut fixture, now);
    let too_far = lease(
        &fixture.lease_key,
        1,
        Tier::T1,
        full_scope(),
        now + MAX_CLOCK_SKEW_SECS + 1,
        9_000,
    );
    assert_eq!(
        fixture
            .agent
            .present_lease(&too_far, now, AccessMode::Online),
        Err(DenyReason::ClockSkew)
    );
    assert_eq!(fixture.agent.effective_tier(), None);

    let at_limit = lease(
        &fixture.lease_key,
        1,
        Tier::T1,
        full_scope(),
        now + MAX_CLOCK_SKEW_SECS,
        9_000,
    );
    let decision = fixture
        .agent
        .present_lease(&at_limit, now, AccessMode::Online)
        .unwrap();
    assert_eq!(decision.tier, Tier::T1);
}

#[test]
fn offline_tier_escalation_is_denied_and_reduction_is_allowed() {
    let mut fixture = boot();
    let now = 1_000;
    enroll(&mut fixture, now);
    let low = lease(&fixture.lease_key, 1, Tier::T1, full_scope(), now, 9_000);
    fixture
        .agent
        .present_lease(&low, now, AccessMode::Online)
        .unwrap();

    let raised = lease(
        &fixture.lease_key,
        2,
        Tier::T3,
        full_scope(),
        now + 100,
        9_000,
    );
    assert_eq!(
        fixture
            .agent
            .present_lease(&raised, now + 100, AccessMode::Offline),
        Err(DenyReason::OfflineEscalation)
    );
    assert_eq!(fixture.agent.effective_tier(), Some(Tier::T1));

    fixture
        .agent
        .present_lease(&low, now + 200, AccessMode::Offline)
        .unwrap();
    assert_eq!(fixture.agent.effective_tier(), Some(Tier::T1));

    let chained = lease(
        &fixture.lease_key,
        3,
        Tier::T0,
        full_scope(),
        now + 300,
        9_000,
    );
    assert_eq!(
        fixture
            .agent
            .present_lease(&chained, now + 300, AccessMode::Offline),
        Err(DenyReason::AutoChain)
    );

    fixture.agent.reduce_effective_tier(Tier::T0).unwrap();
    assert_eq!(fixture.agent.effective_tier(), Some(Tier::T0));
    assert_eq!(
        fixture.agent.reduce_effective_tier(Tier::T1),
        Err(DenyReason::OfflineEscalation)
    );

    fixture
        .agent
        .present_lease(&raised, now + 400, AccessMode::Online)
        .unwrap();
    assert_eq!(fixture.agent.effective_tier(), Some(Tier::T3));
}

#[test]
fn generation_counter_and_revocation_are_monotonic() {
    let mut fixture = boot();
    let now = 1_000;
    enroll(&mut fixture, now);
    let second = lease(&fixture.lease_key, 2, Tier::T1, full_scope(), now, 9_000);
    fixture
        .agent
        .present_lease(&second, now, AccessMode::Online)
        .unwrap();

    let first = lease(
        &fixture.lease_key,
        1,
        Tier::T1,
        full_scope(),
        now + 1,
        9_000,
    );
    assert_eq!(
        fixture
            .agent
            .present_lease(&first, now + 1, AccessMode::Online),
        Err(DenyReason::GenerationRegression)
    );

    let mut revocation = sign_revocation(
        &fixture.lease_key,
        &RevocationNotice {
            org_id: org(),
            device_id: device(),
            through_generation: 2,
            issued_at: now + 2,
        },
    );
    let mut forged = revocation.clone();
    forged.signature[0] ^= 0xff;
    assert_eq!(
        fixture.agent.apply_revocation(&forged, now + 2),
        Err(DenyReason::BadSignature)
    );
    assert!(fixture
        .agent
        .present_lease(&second, now + 2, AccessMode::Online)
        .is_ok());

    fixture
        .agent
        .apply_revocation(&revocation, now + 3)
        .unwrap();
    assert_eq!(
        fixture
            .agent
            .present_lease(&second, now + 4, AccessMode::Online),
        Err(DenyReason::Revoked)
    );

    let third = lease(
        &fixture.lease_key,
        3,
        Tier::T2,
        full_scope(),
        now + 5,
        9_000,
    );
    fixture
        .agent
        .present_lease(&third, now + 5, AccessMode::Online)
        .unwrap();

    revocation = sign_revocation(
        &fixture.lease_key,
        &RevocationNotice {
            org_id: org(),
            device_id: device(),
            through_generation: 1,
            issued_at: now + 6,
        },
    );
    fixture
        .agent
        .apply_revocation(&revocation, now + 6)
        .unwrap();
    assert!(fixture
        .agent
        .present_lease(&third, now + 7, AccessMode::Online)
        .is_ok());

    revocation = sign_revocation(
        &fixture.lease_key,
        &RevocationNotice {
            org_id: org(),
            device_id: device(),
            through_generation: 3,
            issued_at: now + 8,
        },
    );
    fixture
        .agent
        .apply_revocation(&revocation, now + 8)
        .unwrap();
    assert_eq!(
        fixture.agent.access_screen(now + 9),
        Err(DenyReason::Revoked)
    );
}
