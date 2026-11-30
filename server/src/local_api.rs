//! In-process control-plane commands for the loopback listener.
//!
//! Mutual TLS authenticates the socket. It does not authenticate an operator.
//! `create-account`, `enroll`, `lease`, `revoke`, and `revoke-leases` require a
//! live `admin` session from [`IdentityProvider::authenticate`]. A member
//! session is [`Forbidden`](self::FORBIDDEN). `create-org` is the one-time bootstrap and
//! writes the org and the first admin in one transaction. A later call returns
//! [`SetupClosed`](self::SETUP_CLOSED). A failed bootstrap leaves no org.
//! Lease issuance and session lifetime use the server clock. A client `now`
//! field is ignored.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use enki_proto::{
    decode_hex_array, encode_hex, Capability, Credentials, DeviceId, IdentityProvider, OrgId,
    Scope, SessionId, Tier, LOOPBACK_V4,
};

use crate::plane::LocalControlPlane;
use crate::store::{ControlStore, SessionRecord};
use crate::{EnrollmentRequest, LeaseRequest, MemoryStore};

/// Air-gap issuer backed by the in-memory store. Unit tests and `--in-memory` use this.
pub type MemoryPlane = LocalControlPlane<Rc<RefCell<MemoryStore>>>;

/// Error text when bootstrap has already created an org.
pub const SETUP_CLOSED: &str = "SetupClosed";
/// Error text when a privileged command has no live operator session.
pub const UNAUTHENTICATED: &str = "Unauthenticated";
/// Error text when the live session is not an `admin` of the org.
pub const FORBIDDEN: &str = "Forbidden";

/// Apply one local command. An empty body returns the endpoint status line.
///
/// `now` is read from the server clock once per call.
pub fn apply_control_request<S: ControlStore>(
    plane: &mut LocalControlPlane<S>,
    body: &str,
) -> Result<String, String> {
    let now = server_now();
    plane.set_time(now);
    if body.trim().is_empty() {
        return Ok(status_body());
    }
    let fields = parse_fields(body)?;
    let op = fields.get("op").map(String::as_str).unwrap_or("status");
    match op {
        "status" => Ok(status_body()),
        "create-org" => create_org(plane, &fields, now),
        "create-account" => create_account(plane, &fields, now),
        "authenticate" => authenticate(plane, &fields, now),
        "resolve-org" => resolve_org(plane, &fields, now),
        "revoke" => revoke(plane, &fields, now),
        "revoke-leases" => revoke_leases(plane, &fields, now),
        "enroll" => enroll(plane, &fields, now),
        "lease" => lease(plane, &fields, now),
        other => Err(format!("unknown op {other}")),
    }
}

pub fn server_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn status_body() -> String {
    format!(
        "\
ok
identity: local
enrollment: org-bound-device-token
lease: control-plane
listen: {LOOPBACK_V4}
mtls: required
bridges: disabled
"
    )
}

fn create_org<S: ControlStore>(
    plane: &mut LocalControlPlane<S>,
    fields: &BTreeMap<String, String>,
    now: i64,
) -> Result<String, String> {
    if plane.has_any_org().map_err(|error| error.to_string())? {
        return Err(SETUP_CLOSED.to_string());
    }
    let org_id = org(fields)?;
    let display_name = required(fields, "display_name")?;
    let username = required(fields, "username")?;
    let password = required(fields, "password")?;
    if username.is_empty() || password.is_empty() {
        return Err("bootstrap requires the first admin account".to_string());
    }
    let account_id = plane
        .create_org_with_admin(org_id.clone(), display_name, username, password, now)
        .map_err(|error| error.to_string())?;
    Ok(format!("ok\norg_id: {org_id}\naccount_id: {account_id}\n"))
}

fn create_account<S: ControlStore>(
    plane: &mut LocalControlPlane<S>,
    fields: &BTreeMap<String, String>,
    now: i64,
) -> Result<String, String> {
    let org_id = org(fields)?;
    require_operator(plane, fields, now, &org_id)?;
    let username = required(fields, "username")?;
    let password = required(fields, "password")?;
    let account_id = plane
        .create_account(org_id, username, password)
        .map_err(|error| error.to_string())?;
    Ok(format!("ok\naccount_id: {account_id}\n"))
}

fn authenticate<S: ControlStore>(
    plane: &mut LocalControlPlane<S>,
    fields: &BTreeMap<String, String>,
    now: i64,
) -> Result<String, String> {
    let credentials = Credentials {
        org_id: org(fields)?,
        username: required(fields, "username")?.to_string(),
        password: required(fields, "password")?.to_string(),
        now,
    };
    let session =
        IdentityProvider::authenticate(plane, &credentials).map_err(|error| error.to_string())?;
    Ok(format!(
        "\
ok
session_id: {session}
org_id: {org}
account_id: {account}
issued_at: {issued}
expires_at: {expires}
",
        session = session.session_id,
        org = session.org_id,
        account = session.account_id,
        issued = session.issued_at,
        expires = session.expires_at,
    ))
}

fn resolve_org<S: ControlStore>(
    plane: &mut LocalControlPlane<S>,
    fields: &BTreeMap<String, String>,
    now: i64,
) -> Result<String, String> {
    let operator = operator_record(plane, fields, now)?;
    let session = enki_proto::AuthenticatedSession {
        session_id: operator.session_id.clone(),
        org_id: operator.org_id.clone(),
        account_id: operator.account_id.clone(),
        issued_at: operator.issued_at,
        expires_at: operator.expires_at,
    };
    let resolved =
        IdentityProvider::resolve_org(plane, &session).map_err(|error| error.to_string())?;
    Ok(format!(
        "\
ok
org_id: {org}
account_id: {account}
username: {username}
roles: {roles}
",
        org = resolved.org_id,
        account = resolved.account_id,
        username = resolved.username,
        roles = resolved.roles.join(","),
    ))
}

fn revoke<S: ControlStore>(
    plane: &mut LocalControlPlane<S>,
    fields: &BTreeMap<String, String>,
    now: i64,
) -> Result<String, String> {
    let operator = operator_record(plane, fields, now)?;
    require_admin(&operator)?;
    let target = SessionId::new(required(fields, "session")?).map_err(|error| error.to_string())?;
    let record = plane
        .session_record(&target)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "unknown session".to_string())?;
    if record.org_id != operator.org_id {
        return Err(UNAUTHENTICATED.to_string());
    }
    IdentityProvider::revoke(plane, &target).map_err(|error| error.to_string())?;
    Ok(format!("ok\nrevoked: {target}\n"))
}

fn revoke_leases<S: ControlStore>(
    plane: &mut LocalControlPlane<S>,
    fields: &BTreeMap<String, String>,
    now: i64,
) -> Result<String, String> {
    let org_id = org(fields)?;
    require_operator(plane, fields, now, &org_id)?;
    let device_id =
        DeviceId::new(required(fields, "device")?).map_err(|error| error.to_string())?;
    let through = parse_u64(required(fields, "through")?, "through")?;
    let signed = plane
        .revoke_leases_through(&org_id, &device_id, through)
        .map_err(|error| error.to_string())?;
    Ok(format!(
        "\
ok
device_id: {device_id}
through: {through}
signature: {signature}
",
        signature = encode_hex(&signed.signature),
    ))
}

fn enroll<S: ControlStore>(
    plane: &mut LocalControlPlane<S>,
    fields: &BTreeMap<String, String>,
    now: i64,
) -> Result<String, String> {
    let org_id = org(fields)?;
    require_operator(plane, fields, now, &org_id)?;
    let signed = plane
        .issue_enrollment(EnrollmentRequest {
            org_id,
            device_id: DeviceId::new(required(fields, "device")?)
                .map_err(|error| error.to_string())?,
            device_public_key: decode_hex_array(required(fields, "device_public_key")?)
                .map_err(|error| error.to_string())?,
            ttl_secs: integer(fields, "ttl_secs")?,
            generation: parse_u64(required(fields, "generation")?, "generation")?,
        })
        .map_err(|error| error.to_string())?;
    Ok(format!(
        "\
ok
token_id: {token}
org_id: {org}
device_id: {device}
issued_at: {issued}
expires_at: {expires}
signature: {signature}
",
        token = signed.claims.token_id,
        org = signed.claims.org_id,
        device = signed.claims.device_id,
        issued = signed.claims.issued_at,
        expires = signed.claims.expires_at,
        signature = encode_hex(&signed.signature),
    ))
}

fn lease<S: ControlStore>(
    plane: &mut LocalControlPlane<S>,
    fields: &BTreeMap<String, String>,
    now: i64,
) -> Result<String, String> {
    let org_id = org(fields)?;
    require_operator(plane, fields, now, &org_id)?;
    let signed = plane
        .issue_lease(LeaseRequest {
            org_id,
            device_id: DeviceId::new(required(fields, "device")?)
                .map_err(|error| error.to_string())?,
            tier: parse_tier(required(fields, "tier")?)?,
            scope: parse_scope(required(fields, "scope")?)?,
            generation: parse_u64(required(fields, "generation")?, "generation")?,
            ttl_secs: integer(fields, "ttl_secs")?,
        })
        .map_err(|error| error.to_string())?;
    Ok(format!(
        "\
ok
lease_id: {lease}
org_id: {org}
device_id: {device}
tier: {tier}
issued_at: {issued}
expires_at: {expires}
signature: {signature}
",
        lease = signed.lease.lease_id,
        org = signed.lease.org_id,
        device = signed.lease.device_id,
        tier = signed.lease.tier,
        issued = signed.lease.issued_at,
        expires = signed.lease.expires_at,
        signature = encode_hex(&signed.signature),
    ))
}

fn require_operator<S: ControlStore>(
    plane: &LocalControlPlane<S>,
    fields: &BTreeMap<String, String>,
    now: i64,
    expected_org: &OrgId,
) -> Result<SessionRecord, String> {
    let operator = operator_record(plane, fields, now)?;
    if &operator.org_id != expected_org {
        return Err(UNAUTHENTICATED.to_string());
    }
    require_admin(&operator)?;
    Ok(operator)
}

fn require_admin(operator: &SessionRecord) -> Result<(), String> {
    if operator.roles.iter().any(|role| role == "admin") {
        Ok(())
    } else {
        Err(FORBIDDEN.to_string())
    }
}

fn operator_record<S: ControlStore>(
    plane: &LocalControlPlane<S>,
    fields: &BTreeMap<String, String>,
    now: i64,
) -> Result<SessionRecord, String> {
    let Some(token) = fields.get("operator").map(String::as_str) else {
        return Err(UNAUTHENTICATED.to_string());
    };
    let session_id = SessionId::new(token).map_err(|_| UNAUTHENTICATED.to_string())?;
    plane
        .live_session(&session_id, now)
        .map_err(|_| UNAUTHENTICATED.to_string())
}

fn parse_fields(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut fields = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(format!("malformed line {line}"));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err("empty field name".to_string());
        }
        if fields
            .insert(key.to_string(), value.trim().to_string())
            .is_some()
        {
            return Err(format!("duplicate {key}"));
        }
    }
    Ok(fields)
}

fn required<'a>(fields: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, String> {
    fields
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("missing {name}"))
}

fn org(fields: &BTreeMap<String, String>) -> Result<OrgId, String> {
    OrgId::new(required(fields, "org")?).map_err(|error| error.to_string())
}

fn integer(fields: &BTreeMap<String, String>, name: &str) -> Result<i64, String> {
    required(fields, name)?
        .parse()
        .map_err(|_| format!("invalid {name}"))
}

fn parse_u64(value: &str, name: &str) -> Result<u64, String> {
    value.parse().map_err(|_| format!("invalid {name}"))
}

fn parse_tier(value: &str) -> Result<Tier, String> {
    match value {
        "T0" => Ok(Tier::T0),
        "T1" => Ok(Tier::T1),
        "T2" => Ok(Tier::T2),
        "T3" => Ok(Tier::T3),
        _ => Err("invalid tier".to_string()),
    }
}

fn parse_scope(value: &str) -> Result<Scope, String> {
    if value.is_empty() {
        return Ok(Scope::empty());
    }
    let mut capabilities = Vec::new();
    for part in value.split(',') {
        match part {
            "screen" => capabilities.push(Capability::Screen),
            "input" => capabilities.push(Capability::Input),
            _ => return Err("invalid scope".to_string()),
        }
    }
    Ok(Scope::new(capabilities))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plane() -> MemoryPlane {
        LocalControlPlane::bootstrap(&[4u8; 32], &[5u8; 32]).unwrap()
    }

    fn line<'a>(body: &'a str, key: &str) -> &'a str {
        body.lines()
            .find_map(|entry| entry.strip_prefix(&format!("{key}: ")))
            .unwrap_or("")
    }

    fn bootstrap(plane: &mut MemoryPlane) {
        apply_control_request(
            plane,
            "op: create-org\norg: acme\ndisplay_name: Acme\nusername: ada\npassword: correct horse\nnow: 1\n",
        )
        .unwrap();
    }

    fn operator_session(plane: &mut MemoryPlane) -> String {
        let body = apply_control_request(
            plane,
            "op: authenticate\norg: acme\nusername: ada\npassword: correct horse\nnow: 1\n",
        )
        .unwrap();
        line(&body, "session_id").to_string()
    }

    #[test]
    fn status_names_the_local_endpoints() {
        let mut plane = plane();
        let body = apply_control_request(&mut plane, "").unwrap();
        assert!(body.contains("identity: local"));
        assert!(body.contains("enrollment: org-bound-device-token"));
        assert!(body.contains("lease: control-plane"));
        assert!(body.contains("listen: 127.0.0.1"));
        assert!(body.contains("mtls: required"));
        assert!(!body.contains("password"));
    }

    #[test]
    fn unauthenticated_mutations_are_rejected_and_setup_closes() {
        let mut plane = plane();
        for body in [
            "op: create-account\norg: acme\nusername: ada\npassword: correct horse\n",
            "op: enroll\norg: acme\ndevice: device-1\ndevice_public_key: 0606060606060606060606060606060606060606060606060606060606060606\nttl_secs: 60\ngeneration: 1\n",
            "op: lease\norg: acme\ndevice: device-1\ntier: T1\nscope: screen\nttl_secs: 60\ngeneration: 1\n",
            "op: revoke\nsession: sess-0000000000000001\n",
            "op: revoke-leases\norg: acme\ndevice: device-1\nthrough: 1\n",
        ] {
            let error = apply_control_request(&mut plane, body).unwrap_err();
            assert_eq!(error, UNAUTHENTICATED, "{body}");
        }
        bootstrap(&mut plane);
        let closed = apply_control_request(
            &mut plane,
            "op: create-org\norg: other\ndisplay_name: Other\nusername: grace\npassword: secret\n",
        )
        .unwrap_err();
        assert_eq!(closed, SETUP_CLOSED);
    }

    #[test]
    fn session_ids_are_random_and_server_time_stamps_leases() {
        let mut plane = plane();
        let before = server_now();
        bootstrap(&mut plane);
        let first = operator_session(&mut plane);
        let second = operator_session(&mut plane);
        assert_ne!(first, second);
        assert_ne!(first, "sess-0000000000000001");
        let entropy = first.strip_prefix("sess-").expect("prefix");
        assert!(
            entropy.len() >= 32,
            "session token is shorter than 128 bits"
        );
        assert!(entropy
            .chars()
            .all(|character| character.is_ascii_hexdigit()));
        let device_key = encode_hex(&[6u8; 32]);
        let enrolled = apply_control_request(
            &mut plane,
            &format!(
                "op: enroll\noperator: {first}\norg: acme\ndevice: device-1\ndevice_public_key: {device_key}\nttl_secs: 60\ngeneration: 1\nnow: 1\n"
            ),
        )
        .unwrap();
        let issued: i64 = line(&enrolled, "issued_at").parse().unwrap();
        assert_ne!(issued, 1);
        let leased = apply_control_request(
            &mut plane,
            &format!(
                "op: lease\noperator: {first}\norg: acme\ndevice: device-1\ntier: T1\nscope: screen\nttl_secs: 60\ngeneration: 1\nnow: 1\n"
            ),
        )
        .unwrap();
        let after = server_now();
        let lease_issued: i64 = line(&leased, "issued_at").parse().unwrap();
        assert!(issued >= before && issued <= after);
        assert!(lease_issued >= before && lease_issued <= after);
        assert_ne!(lease_issued, 1);
        assert!(leased.contains("tier: T1"));
        let account = apply_control_request(
            &mut plane,
            &format!(
                "op: create-account\noperator: {first}\norg: acme\nusername: grace\npassword: other secret\nnow: 1\n"
            ),
        )
        .unwrap();
        assert!(account.contains("account_id:"));
        assert!(!account.contains("other secret"));
        let revoked = apply_control_request(
            &mut plane,
            &format!("op: revoke\noperator: {first}\nsession: {second}\nnow: 1\n"),
        )
        .unwrap();
        assert!(revoked.contains("revoked:"));
        let again = apply_control_request(
            &mut plane,
            &format!(
                "op: lease\noperator: {second}\norg: acme\ndevice: device-1\ntier: T1\nscope: screen\nttl_secs: 60\ngeneration: 2\n"
            ),
        )
        .unwrap_err();
        assert_eq!(again, UNAUTHENTICATED);
    }

    #[test]
    fn a_member_cannot_mint_a_t3_lease() {
        let mut plane = plane();
        bootstrap(&mut plane);
        let admin = operator_session(&mut plane);
        apply_control_request(
            &mut plane,
            &format!(
                "op: create-account\noperator: {admin}\norg: acme\nusername: grace\npassword: other secret\n"
            ),
        )
        .unwrap();
        let member_body = apply_control_request(
            &mut plane,
            "op: authenticate\norg: acme\nusername: grace\npassword: other secret\n",
        )
        .unwrap();
        let member = line(&member_body, "session_id");
        let device_key = encode_hex(&[6u8; 32]);
        let denied = apply_control_request(
            &mut plane,
            &format!(
                "op: lease\noperator: {member}\norg: acme\ndevice: device-1\ntier: T3\nscope: screen,input\nttl_secs: 60\ngeneration: 1\n"
            ),
        )
        .unwrap_err();
        assert_eq!(denied, FORBIDDEN);
        for body in [
            format!("op: enroll\noperator: {member}\norg: acme\ndevice: device-1\ndevice_public_key: {device_key}\nttl_secs: 60\ngeneration: 1\n"),
            format!("op: create-account\noperator: {member}\norg: acme\nusername: ivy\npassword: third secret\n"),
            format!("op: revoke\noperator: {member}\nsession: {admin}\n"),
            format!("op: revoke-leases\noperator: {member}\norg: acme\ndevice: device-1\nthrough: 1\n"),
        ] {
            let error = apply_control_request(&mut plane, &body).unwrap_err();
            assert_eq!(error, FORBIDDEN, "{body}");
        }
        let raised = apply_control_request(
            &mut plane,
            &format!(
                "op: revoke-leases\noperator: {admin}\norg: acme\ndevice: device-1\nthrough: 2\n"
            ),
        )
        .unwrap();
        assert_eq!(line(&raised, "through"), "2");
        let under_floor = apply_control_request(
            &mut plane,
            &format!(
                "op: lease\noperator: {admin}\norg: acme\ndevice: device-1\ntier: T3\nscope: screen,input\nttl_secs: 60\ngeneration: 2\n"
            ),
        )
        .unwrap_err();
        assert!(under_floor.contains("revocation floor"), "{under_floor}");
        let minted = apply_control_request(
            &mut plane,
            &format!(
                "op: lease\noperator: {admin}\norg: acme\ndevice: device-1\ntier: T3\nscope: screen,input\nttl_secs: 60\ngeneration: 3\n"
            ),
        )
        .unwrap();
        assert!(minted.contains("tier: T3"));
    }

    #[test]
    fn a_failed_bootstrap_does_not_close_setup() {
        let store = Rc::new(RefCell::new(MemoryStore::default()));
        let mut plane = LocalControlPlane::open(Rc::clone(&store), &[4u8; 32], &[5u8; 32]).unwrap();
        store.borrow_mut().fail_next_account_insert();
        let error = apply_control_request(
            &mut plane,
            "op: create-org\norg: acme\ndisplay_name: Acme\nusername: ada\npassword: correct horse\n",
        )
        .unwrap_err();
        assert_ne!(error, SETUP_CLOSED);
        assert!(!plane.has_any_org().unwrap());
        let body = apply_control_request(
            &mut plane,
            "op: create-org\norg: acme\ndisplay_name: Acme\nusername: ada\npassword: correct horse\n",
        )
        .unwrap();
        assert!(body.contains("org_id: acme"));
        assert!(body.contains("account_id:"));
        let session = operator_session(&mut plane);
        let resolved = apply_control_request(
            &mut plane,
            &format!("op: resolve-org\noperator: {session}\n"),
        )
        .unwrap();
        assert!(resolved.contains("roles: admin"));
        assert!(resolved.contains("username: ada"));
    }
}
