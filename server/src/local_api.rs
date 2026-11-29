//! In-process control-plane commands for the loopback listener.
//!
//! Identity, enrollment, and lease issuance stay separate operations. A command
//! body is operator-supplied text on an already authenticated mutual-TLS frame.
//! Passwords are accepted as input and are not copied into the response.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use enki_proto::{
    decode_hex_array, encode_hex, AccountId, Capability, Credentials, DeviceId, IdentityProvider,
    OrgId, Scope, SessionId, Tier, LOOPBACK_V4,
};

use crate::plane::LocalControlPlane;
use crate::{EnrollmentRequest, LeaseRequest, MemoryStore};

/// Air-gap issuer backed by the in-memory store.
pub type MemoryPlane = LocalControlPlane<Rc<RefCell<MemoryStore>>>;

/// Apply one local command. An empty body returns the endpoint status line.
pub fn apply_control_request(plane: &mut MemoryPlane, body: &str) -> Result<String, String> {
    if body.trim().is_empty() {
        return Ok(status_body());
    }
    let fields = parse_fields(body)?;
    let op = fields.get("op").map(String::as_str).unwrap_or("status");
    match op {
        "status" => Ok(status_body()),
        "create-org" => create_org(plane, &fields),
        "create-account" => create_account(plane, &fields),
        "authenticate" => authenticate(plane, &fields),
        "resolve-org" => resolve_org(plane, &fields),
        "revoke" => revoke(plane, &fields),
        "enroll" => enroll(plane, &fields),
        "lease" => lease(plane, &fields),
        other => Err(format!("unknown op {other}")),
    }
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

fn create_org(
    plane: &mut MemoryPlane,
    fields: &BTreeMap<String, String>,
) -> Result<String, String> {
    let org_id = org(fields)?;
    let display_name = required(fields, "display_name")?;
    let now = integer(fields, "now")?;
    plane
        .create_org(org_id.clone(), display_name, now)
        .map_err(|error| error.to_string())?;
    Ok(format!("ok\norg_id: {org_id}\n"))
}

fn create_account(
    plane: &mut MemoryPlane,
    fields: &BTreeMap<String, String>,
) -> Result<String, String> {
    let org_id = org(fields)?;
    let username = required(fields, "username")?;
    let password = required(fields, "password")?;
    let account_id = plane
        .create_account(org_id, username, password)
        .map_err(|error| error.to_string())?;
    Ok(format!("ok\naccount_id: {account_id}\n"))
}

fn authenticate(
    plane: &mut MemoryPlane,
    fields: &BTreeMap<String, String>,
) -> Result<String, String> {
    let credentials = Credentials {
        org_id: org(fields)?,
        username: required(fields, "username")?.to_string(),
        password: required(fields, "password")?.to_string(),
        now: integer(fields, "now")?,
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

fn resolve_org(
    plane: &mut MemoryPlane,
    fields: &BTreeMap<String, String>,
) -> Result<String, String> {
    let now = integer(fields, "now")?;
    plane.set_time(now);
    let session = enki_proto::AuthenticatedSession {
        session_id: SessionId::new(required(fields, "session")?)
            .map_err(|error| error.to_string())?,
        org_id: org(fields)?,
        account_id: AccountId::new(required(fields, "account")?)
            .map_err(|error| error.to_string())?,
        issued_at: now,
        expires_at: now.saturating_add(1),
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

fn revoke(plane: &mut MemoryPlane, fields: &BTreeMap<String, String>) -> Result<String, String> {
    let session_id =
        SessionId::new(required(fields, "session")?).map_err(|error| error.to_string())?;
    IdentityProvider::revoke(plane, &session_id).map_err(|error| error.to_string())?;
    Ok(format!("ok\nrevoked: {session_id}\n"))
}

fn enroll(plane: &mut MemoryPlane, fields: &BTreeMap<String, String>) -> Result<String, String> {
    plane.set_time(integer(fields, "now")?);
    let signed = plane
        .issue_enrollment(EnrollmentRequest {
            org_id: org(fields)?,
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
expires_at: {expires}
signature: {signature}
",
        token = signed.claims.token_id,
        org = signed.claims.org_id,
        device = signed.claims.device_id,
        expires = signed.claims.expires_at,
        signature = encode_hex(&signed.signature),
    ))
}

fn lease(plane: &mut MemoryPlane, fields: &BTreeMap<String, String>) -> Result<String, String> {
    plane.set_time(integer(fields, "now")?);
    let signed = plane
        .issue_lease(LeaseRequest {
            org_id: org(fields)?,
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
expires_at: {expires}
signature: {signature}
",
        lease = signed.lease.lease_id,
        org = signed.lease.org_id,
        device = signed.lease.device_id,
        tier = signed.lease.tier,
        expires = signed.lease.expires_at,
        signature = encode_hex(&signed.signature),
    ))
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
    fn identity_enrollment_and_lease_round_trip() {
        let mut plane = plane();
        apply_control_request(
            &mut plane,
            "op: create-org\norg: acme\ndisplay_name: Acme\nnow: 1000\n",
        )
        .unwrap();
        let account = apply_control_request(
            &mut plane,
            "op: create-account\norg: acme\nusername: ada\npassword: correct horse\n",
        )
        .unwrap();
        assert!(account.contains("account_id:"));
        let session = apply_control_request(
            &mut plane,
            "op: authenticate\norg: acme\nusername: ada\npassword: correct horse\nnow: 1000\n",
        )
        .unwrap();
        assert!(session.contains("session_id:"));
        assert!(!session.contains("correct horse"));
        let device_key = encode_hex(&[6u8; 32]);
        let enrolled = apply_control_request(
            &mut plane,
            &format!(
                "op: enroll\norg: acme\ndevice: device-1\ndevice_public_key: {device_key}\nttl_secs: 60\ngeneration: 1\nnow: 1000\n"
            ),
        )
        .unwrap();
        assert!(enrolled.contains("token_id:"));
        let leased = apply_control_request(
            &mut plane,
            "op: lease\norg: acme\ndevice: device-1\ntier: T1\nscope: screen\nttl_secs: 60\ngeneration: 1\nnow: 1000\n",
        )
        .unwrap();
        assert!(leased.contains("lease_id:"));
        assert!(leased.contains("tier: T1"));
    }
}
