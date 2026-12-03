//! Loopback Postgres restart persistence.
//!
//! The live path runs when `ENKI_POSTGRES_DSN` names `127.0.0.1`. The
//! `postgres-restart` CI job sets that variable. This test applies migrations
//! `0001` through `0003` when the schema is empty, then runs
//! `serve_restart_persists_org_audit_and_revocation_floor`. Without the
//! variable the test only checks the append-only migration text, so a default
//! `cargo test` does not open a socket.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use enki_proto::{
    encode_hex, CertifiedIdentity, ClientStream, DeviceId, FrameKind, LoopbackAddr, OpaquePayload,
    OrgId, RendezvousId, RoutingMetadata, ServerPin, WireFrame,
};
use enki_server::{AccountRecord, ControlStore, OrgRecord, PostgresStore, StoreError};
use rcgen::{CertificateParams, KeyPair};

const ORG: &str = "acme";
const DEVICE: &str = "device-1";
const FLOOR: u64 = 4;

#[test]
fn serve_restart_persists_org_audit_and_revocation_floor() {
    let sql = enki_server::AUDIT_MIGRATION_SQL.to_ascii_lowercase();
    assert!(sql.contains("before update or delete"));
    assert!(sql.contains("before truncate"));
    assert!(sql.contains("audit_records is append-only"));
    let Ok(dsn) = std::env::var("ENKI_POSTGRES_DSN") else {
        return;
    };
    live(&dsn).unwrap_or_else(|error| panic!("{error}"));
}

fn live(dsn: &str) -> Result<(), String> {
    enki_server::require_loopback_postgres_dsn(dsn).map_err(|error| error.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(ensure_schema(dsn))?;
    runtime.block_on(reset_rows(dsn))?;
    assert_account_failure_rolls_back(dsn)?;
    runtime.block_on(reset_rows(dsn))?;
    let baseline = runtime.block_on(audit_count(dsn, ORG))?;

    let dir = std::env::temp_dir().join(format!("enki-restart-{}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let material = write_material(&dir)?;
    let mut server = ServerProc::spawn(dsn, &material, 0)?;
    let created = expect_ack(
        runtime
            .block_on(exchange(server.port, &material, create_org_body()))
            .map_err(|error| format!("{error}\n{}", server.stderr()))?,
    )?;
    if !created.contains("org_id: acme") {
        return Err(format!("create-org failed: {created}"));
    }
    let session = expect_ack(
        runtime
            .block_on(exchange(server.port, &material, authenticate_body()))
            .map_err(|error| format!("{error}\n{}", server.stderr()))?,
    )?;
    let session_id = field(&session, "session_id")?;
    let raised = expect_ack(
        runtime
            .block_on(exchange(
                server.port,
                &material,
                format!(
                    "op: revoke-leases\noperator: {session_id}\norg: {ORG}\ndevice: {DEVICE}\nthrough: {FLOOR}\n"
                ),
            ))
            .map_err(|error| format!("{error}\n{}", server.stderr()))?,
    )?;
    if field(&raised, "through")? != FLOOR.to_string() {
        return Err(format!("revoke-leases did not store the floor: {raised}"));
    }
    let before = runtime.block_on(audit_count(dsn, ORG))?;
    if before <= baseline {
        return Err(format!(
            "org audit row was not written: baseline {baseline}, after create {before}"
        ));
    }
    server.stop()?;
    let mut restarted = ServerProc::spawn(dsn, &material, 0)?;
    let resolved = expect_ack(
        runtime
            .block_on(exchange(
                restarted.port,
                &material,
                format!("op: resolve-org\noperator: {session_id}\n"),
            ))
            .map_err(|error| format!("{error}\n{}", restarted.stderr()))?,
    )?;
    if !resolved.contains("roles: admin") || !resolved.contains("username: ada") {
        return Err(format!("session did not survive restart: {resolved}"));
    }
    let denied = runtime
        .block_on(exchange(
            restarted.port,
            &material,
            format!(
                "op: lease\noperator: {session_id}\norg: {ORG}\ndevice: {DEVICE}\ntier: T3\nscope: screen,input\nttl_secs: 60\ngeneration: {FLOOR}\n"
            ),
        ))
        .map_err(|error| format!("{error}\n{}", restarted.stderr()))?;
    let Reply::Denied(denied_body) = denied else {
        return Err(format!(
            "restarted server accepted a lease at the revocation floor: {denied:?}"
        ));
    };
    if !denied_body.contains("revocation floor") {
        return Err(format!(
            "restarted server did not cite the revocation floor: {denied_body}"
        ));
    }
    let issued = expect_ack(
        runtime
            .block_on(exchange(
                restarted.port,
                &material,
                format!(
                    "op: lease\noperator: {session_id}\norg: {ORG}\ndevice: {DEVICE}\ntier: T3\nscope: screen,input\nttl_secs: 60\ngeneration: {}\n",
                    FLOOR + 1
                ),
            ))
            .map_err(|error| format!("{error}\n{}", restarted.stderr()))?,
    )?;
    if !issued.contains("tier: T3") {
        return Err(format!(
            "restarted server refused a lease above the floor: {issued}"
        ));
    }
    let floor = runtime.block_on(stored_floor(dsn))?;
    if floor != Some(FLOOR) {
        return Err(format!(
            "revocation floor did not survive restart: {floor:?}"
        ));
    }
    let after = runtime.block_on(audit_count(dsn, ORG))?;
    if after != before {
        return Err(format!(
            "audit count changed across restart: {before} then {after}"
        ));
    }
    let name = runtime.block_on(org_name(dsn))?;
    if name.as_deref() != Some("Acme") {
        return Err(format!("org did not survive restart: {name:?}"));
    }
    runtime.block_on(reject_audit_mutations(dsn))?;
    let still = runtime.block_on(audit_count(dsn, ORG))?;
    if still != before {
        return Err(format!(
            "rejected audit mutation changed the row count: {still}"
        ));
    }
    restarted.stop()?;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn assert_account_failure_rolls_back(dsn: &str) -> Result<(), String> {
    let mut store = PostgresStore::connect(dsn).map_err(|error| error.to_string())?;
    let kept = OrgId::new("rollback-org").map_err(|error| error.to_string())?;
    let dropped = OrgId::new("rollback-other").map_err(|error| error.to_string())?;
    let account_id =
        enki_proto::AccountId::new("acct-0000000000000001").map_err(|error| error.to_string())?;
    ControlStore::insert_org_and_account(
        &mut store,
        &org_record(kept.clone(), "Rollback"),
        &account_record(kept, account_id.clone(), "probe"),
    )
    .map_err(|error| error.to_string())?;
    let error = ControlStore::insert_org_and_account(
        &mut store,
        &org_record(dropped.clone(), "Other"),
        &account_record(dropped.clone(), account_id, "grace"),
    )
    .unwrap_err();
    if error != StoreError::Duplicate {
        return Err(format!("expected duplicate account rollback, got {error}"));
    }
    ControlStore::insert_org(&mut store, &org_record(dropped, "Other"))
        .map_err(|error| format!("rolled-back org was still present: {error}"))?;
    Ok(())
}

fn org_record(org_id: OrgId, name: &str) -> OrgRecord {
    OrgRecord {
        org_id,
        display_name: name.to_string(),
        created_at: 1,
    }
}

fn account_record(
    org_id: OrgId,
    account_id: enki_proto::AccountId,
    username: &str,
) -> AccountRecord {
    AccountRecord {
        account_id,
        org_id,
        username: username.to_string(),
        password_salt: [9u8; 16],
        password_hash: [8u8; 32],
        roles: vec!["admin".to_string()],
    }
}

struct Material {
    cert: PathBuf,
    key: PathBuf,
    pin: PathBuf,
    lease_seed: PathBuf,
    enrollment_seed: PathBuf,
    client: CertifiedIdentity,
    server_pin: ServerPin,
}

fn write_material(dir: &std::path::Path) -> Result<Material, String> {
    let server = identity("server.enki")?;
    let client = identity("client.enki")?;
    let cert = dir.join("server.der");
    let key = dir.join("server.pkcs8");
    let pin = dir.join("client.pin");
    let lease_seed = dir.join("lease.seed");
    let enrollment_seed = dir.join("enrollment.seed");
    fs::write(&cert, &server.cert).map_err(|error| error.to_string())?;
    fs::write(&key, &server.key).map_err(|error| error.to_string())?;
    fs::write(&pin, encode_hex(&client.identity.spki().as_bytes()))
        .map_err(|error| error.to_string())?;
    let lease = [4u8; 32];
    let enrollment = [5u8; 32];
    fs::write(&lease_seed, lease).map_err(|error| error.to_string())?;
    fs::write(&enrollment_seed, enrollment).map_err(|error| error.to_string())?;
    let server_identity =
        CertifiedIdentity::from_der(server.cert, server.key).map_err(|error| error.to_string())?;
    let server_pin =
        ServerPin::new("server.enki", server_identity.spki()).map_err(|error| error.to_string())?;
    Ok(Material {
        cert,
        key,
        pin,
        lease_seed,
        enrollment_seed,
        client: client.identity,
        server_pin,
    })
}

struct Generated {
    identity: CertifiedIdentity,
    cert: Vec<u8>,
    key: Vec<u8>,
}

fn identity(name: &str) -> Result<Generated, String> {
    let key = KeyPair::generate().map_err(|error| error.to_string())?;
    let params =
        CertificateParams::new(vec![name.to_string()]).map_err(|error| error.to_string())?;
    let cert = params
        .self_signed(&key)
        .map_err(|error| error.to_string())?;
    let cert_der = cert.der().as_ref().to_vec();
    let key_der = key.serialize_der();
    let identity = CertifiedIdentity::from_der(cert_der.clone(), key_der.clone())
        .map_err(|error| error.to_string())?;
    Ok(Generated {
        identity,
        cert: cert_der,
        key: key_der,
    })
}

struct ServerProc {
    child: Option<Child>,
    port: u16,
    stderr: Arc<Mutex<String>>,
}

impl ServerProc {
    fn spawn(dsn: &str, material: &Material, port: u16) -> Result<Self, String> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_enki-server"))
            .arg("serve")
            .arg("--cert")
            .arg(&material.cert)
            .arg("--key")
            .arg(&material.key)
            .arg("--client-pin")
            .arg(&material.pin)
            .arg("--lease-seed")
            .arg(&material.lease_seed)
            .arg("--enrollment-seed")
            .arg(&material.enrollment_seed)
            .arg("--postgres-dsn")
            .arg(dsn)
            .arg("--port")
            .arg(port.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| error.to_string())?;
        let stdout = child.stdout.take().ok_or("server stdout was missing")?;
        let stderr = child.stderr.take().ok_or("server stderr was missing")?;
        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_for_thread = Arc::clone(&stderr_buf);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(mut guard) = stderr_for_thread.lock() {
                            guard.push_str(&line);
                        }
                    }
                }
            }
        });
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        let _ = tx.send(Err("server closed stdout before listening".to_string()));
                        break;
                    }
                    Ok(_) => {
                        if let Some(bound) = parse_port(&line) {
                            let _ = tx.send(Ok(bound));
                            let mut rest = Vec::new();
                            let _ = std::io::Read::read_to_end(&mut reader, &mut rest);
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = tx.send(Err(error.to_string()));
                        break;
                    }
                }
            }
        });
        let bound = rx
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| "timed out waiting for enki-server".to_string())?;
        let bound = match bound {
            Ok(port) => port,
            Err(error) => {
                std::thread::sleep(Duration::from_millis(200));
                let logged = stderr_buf
                    .lock()
                    .map(|guard| guard.clone())
                    .unwrap_or_default();
                return Err(format!("{error}\n{logged}"));
            }
        };
        if port != 0 && bound != port {
            return Err(format!("server bound {bound}, expected {port}"));
        }
        Ok(Self {
            child: Some(child),
            port: bound,
            stderr: stderr_buf,
        })
    }

    fn stderr(&self) -> String {
        self.stderr
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn stop(&mut self) -> Result<(), String> {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.child = None;
        Ok(())
    }
}

impl Drop for ServerProc {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn parse_port(line: &str) -> Option<u16> {
    let rest = line.trim().strip_prefix("listening 127.0.0.1:")?;
    rest.split_whitespace().next()?.parse().ok()
}

fn create_org_body() -> String {
    "op: create-org\norg: acme\ndisplay_name: Acme\nusername: ada\npassword: correct horse\n"
        .to_string()
}

fn authenticate_body() -> String {
    "op: authenticate\norg: acme\nusername: ada\npassword: correct horse\n".to_string()
}

fn field(body: &str, key: &str) -> Result<String, String> {
    body.lines()
        .find_map(|entry| entry.strip_prefix(&format!("{key}: ")))
        .map(str::to_string)
        .ok_or_else(|| format!("missing {key} in {body}"))
}

fn routing() -> RoutingMetadata {
    RoutingMetadata {
        org_id: OrgId::new(ORG).expect("org"),
        session_id: RendezvousId::new("sess-restart").expect("session"),
        source: DeviceId::new(DEVICE).expect("device"),
        destination: DeviceId::new("peer-1").expect("peer"),
    }
}

#[derive(Debug)]
enum Reply {
    Ack(String),
    Denied(String),
}

fn expect_ack(reply: Reply) -> Result<String, String> {
    match reply {
        Reply::Ack(body) => Ok(body),
        Reply::Denied(body) => Err(format!("command was denied: {body}")),
    }
}

async fn exchange(port: u16, material: &Material, body: String) -> Result<Reply, String> {
    let mut last = String::from("no attempt");
    for _ in 0..20 {
        match exchange_once(port, material, &body).await {
            Ok(reply) => return Ok(reply),
            Err(error) => {
                last = error;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    Err(last)
}

async fn exchange_once(port: u16, material: &Material, body: &str) -> Result<Reply, String> {
    let mut stream = ClientStream::connect(
        LoopbackAddr::new(port),
        &material.client,
        &material.server_pin,
    )
    .await
    .map_err(|error| error.to_string())?;
    let frame = WireFrame {
        kind: FrameKind::Data,
        metadata: routing(),
        payload: OpaquePayload::new(body.as_bytes().to_vec()),
    };
    stream
        .write_frame(&frame)
        .await
        .map_err(|error| error.to_string())?;
    let reply = stream
        .read_frame()
        .await
        .map_err(|error| error.to_string())?;
    let text = String::from_utf8(reply.payload.control_plane_bytes().to_vec())
        .map_err(|error| error.to_string())?;
    if reply.kind == FrameKind::Ack {
        Ok(Reply::Ack(text))
    } else {
        Ok(Reply::Denied(text))
    }
}

async fn connect(dsn: &str) -> Result<tokio_postgres::Client, String> {
    let (client, connection) = tokio::time::timeout(
        Duration::from_secs(10),
        tokio_postgres::connect(dsn, tokio_postgres::NoTls),
    )
    .await
    .map_err(|_| "timed out connecting to postgres".to_string())?
    .map_err(|error| error.to_string())?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

async fn ensure_schema(dsn: &str) -> Result<(), String> {
    let client = connect(dsn).await?;
    let orgs = relation_exists(&client, "orgs").await?;
    let recordings = relation_exists(&client, "recording_envelopes").await?;
    let audit = relation_exists(&client, "audit_records").await?;
    if orgs && recordings && audit {
        return Ok(());
    }
    if orgs || recordings || audit {
        return Err("schema is partial; apply migrations 0001, 0002, and 0003".into());
    }
    for sql in enki_server::migrations() {
        client
            .batch_execute(sql)
            .await
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

async fn relation_exists(client: &tokio_postgres::Client, name: &str) -> Result<bool, String> {
    let row = client
        .query_one(
            "SELECT to_regclass($1::text) IS NOT NULL",
            &[&format!("public.{name}")],
        )
        .await
        .map_err(|error| error.to_string())?;
    row.try_get(0).map_err(|error| error.to_string())
}

async fn reset_rows(dsn: &str) -> Result<(), String> {
    let client = connect(dsn).await?;
    client
        .batch_execute(
            "DELETE FROM revocation_floors;\n\
             DELETE FROM leases;\n\
             DELETE FROM enrollment_tokens;\n\
             DELETE FROM sessions;\n\
             DELETE FROM recording_envelopes;\n\
             DELETE FROM accounts;\n\
             DELETE FROM orgs;",
        )
        .await
        .map_err(|error| error.to_string())?;
    Ok(())
}

async fn audit_count(dsn: &str, org_id: &str) -> Result<i64, String> {
    let client = connect(dsn).await?;
    let row = client
        .query_one(
            "SELECT count(*)::bigint FROM audit_records WHERE org_id = $1 AND kind = 'org.created'",
            &[&org_id],
        )
        .await
        .map_err(|error| error.to_string())?;
    row.try_get(0).map_err(|error| error.to_string())
}

async fn stored_floor(dsn: &str) -> Result<Option<u64>, String> {
    let client = connect(dsn).await?;
    let row = client
        .query_opt(
            "SELECT through_generation FROM revocation_floors WHERE org_id = $1 AND device_id = $2",
            &[&ORG, &DEVICE],
        )
        .await
        .map_err(|error| error.to_string())?;
    match row {
        Some(row) => {
            let value: i64 = row.try_get(0).map_err(|error| error.to_string())?;
            u64::try_from(value)
                .map(Some)
                .map_err(|error| error.to_string())
        }
        None => Ok(None),
    }
}

async fn org_name(dsn: &str) -> Result<Option<String>, String> {
    let client = connect(dsn).await?;
    let row = client
        .query_opt("SELECT display_name FROM orgs WHERE org_id = $1", &[&ORG])
        .await
        .map_err(|error| error.to_string())?;
    row.map(|row| row.try_get(0).map_err(|error| error.to_string()))
        .transpose()
}

async fn reject_audit_mutations(dsn: &str) -> Result<(), String> {
    let client = connect(dsn).await?;
    for sql in [
        "UPDATE audit_records SET detail = 'tamper'",
        "DELETE FROM audit_records",
        "TRUNCATE audit_records",
    ] {
        let error = client
            .batch_execute(sql)
            .await
            .err()
            .ok_or_else(|| format!("{sql} was accepted"))?;
        let text = error.to_string();
        if !text.contains("append-only") {
            return Err(format!(
                "{sql} failed without the append-only rejection: {text}"
            ));
        }
    }
    Ok(())
}
