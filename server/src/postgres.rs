//! Postgres repository for the local control plane.
//!
//! [`PostgresStore`] speaks the postgres protocol to `127.0.0.1` only. The
//! connector is the local protocol on that socket. It is not a certificate
//! verification switch, and the mTLS path has no equivalent. Unit tests use
//! [`crate::MemoryStore`] and do not open this connection.

use std::sync::{Arc, Mutex};

use enki_proto::{
    AccountId, Capability, DeviceId, Lease, LeaseId, OrgId, Scope, SessionId,
    SignedEnrollmentToken, SignedLease, Tier, TokenId,
};
use tokio_postgres::error::SqlState;
use tokio_postgres::Client;

use crate::store::{
    AccountRecord, ControlStore, EnrollmentRecord, LeaseRecord, OrgRecord, SessionRecord,
    StoreError,
};

macro_rules! drive {
    ($store:expr, |$client:ident| $body:expr) => {{
        let handle = $store.runtime.handle().clone();
        let cell = &$store.client;
        handle.block_on(async move {
            let mut guard = cell.lock().await;
            let $client = &mut *guard;
            $body.await
        })
    }};
}

const INSERT_ORG: &str = "\
INSERT INTO orgs (org_id, display_name, created_at)
VALUES ($1, $2, $3)";

const SELECT_ORG_EXISTS: &str = "SELECT EXISTS (SELECT 1 FROM orgs)";

const INSERT_ACCOUNT: &str = "\
INSERT INTO accounts (account_id, org_id, username, password_salt, password_hash, roles)
VALUES ($1, $2, $3, $4, $5, $6)";

const SELECT_ACCOUNT: &str = "\
SELECT account_id, org_id, username, password_salt, password_hash, roles
FROM accounts WHERE org_id = $1 AND username = $2";

const INSERT_SESSION: &str = "\
INSERT INTO sessions (session_id, account_id, org_id, username, roles, issued_at, expires_at, revoked)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)";

const SELECT_SESSION: &str = "\
SELECT session_id, account_id, org_id, username, roles, issued_at, expires_at, revoked
FROM sessions WHERE session_id = $1";

const REVOKE_SESSION: &str = "UPDATE sessions SET revoked = TRUE WHERE session_id = $1";

const INSERT_ENROLLMENT: &str = "\
INSERT INTO enrollment_tokens (
    token_id, org_id, device_id, device_public_key, generation, issued_at, expires_at, signature, revoked
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)";

const SELECT_ENROLLMENT: &str = "\
SELECT token_id, org_id, device_id, device_public_key, generation, issued_at, expires_at, signature, revoked
FROM enrollment_tokens WHERE token_id = $1";

const INSERT_LEASE: &str = "\
INSERT INTO leases (
    lease_id, org_id, device_id, tier, scope, generation, issued_at, expires_at, signature, revoked
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)";

const SELECT_LEASE: &str = "\
SELECT lease_id, org_id, device_id, tier, scope, generation, issued_at, expires_at, signature, revoked
FROM leases WHERE lease_id = $1";

const SELECT_FLOOR: &str = "\
SELECT through_generation FROM revocation_floors WHERE org_id = $1 AND device_id = $2";

const UPSERT_FLOOR: &str = "\
INSERT INTO revocation_floors (org_id, device_id, through_generation)
VALUES ($1, $2, $3)
ON CONFLICT (org_id, device_id)
DO UPDATE SET through_generation = GREATEST(revocation_floors.through_generation, EXCLUDED.through_generation)
RETURNING through_generation";

const REVOKE_LEASES: &str = "\
UPDATE leases SET revoked = TRUE
WHERE org_id = $1 AND device_id = $2 AND generation <= $3";

const INSERT_AUDIT: &str = "\
INSERT INTO audit_records (recorded_at, org_id, kind, subject_id, detail)
VALUES ($1, $2, $3, $4, $5)";

/// Statements the repository sends. Audit rows are inserted and never updated.
#[cfg(test)]
pub fn postgres_statements() -> &'static [&'static str] {
    &[
        INSERT_ORG,
        INSERT_ACCOUNT,
        SELECT_ACCOUNT,
        INSERT_SESSION,
        SELECT_SESSION,
        REVOKE_SESSION,
        INSERT_ENROLLMENT,
        SELECT_ENROLLMENT,
        INSERT_LEASE,
        SELECT_LEASE,
        SELECT_FLOOR,
        UPSERT_FLOOR,
        REVOKE_LEASES,
        INSERT_AUDIT,
    ]
}

/// Loopback handshake bound. A service that accepts TCP and then stalls
/// cannot hold the postgres-restart job open.
const POSTGRES_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Reject a DSN whose host is not `127.0.0.1`.
pub fn require_loopback_postgres_dsn(dsn: &str) -> Result<(), StoreError> {
    let host = dsn_host(dsn).ok_or_else(|| {
        StoreError::Unavailable("postgres dsn must set host to 127.0.0.1".to_string())
    })?;
    if host == "127.0.0.1" {
        Ok(())
    } else {
        Err(StoreError::Unavailable(
            "postgres dsn host must be 127.0.0.1".to_string(),
        ))
    }
}

/// Blocking repository over `tokio-postgres`.
pub struct PostgresStore {
    runtime: tokio::runtime::Runtime,
    client: tokio::sync::Mutex<Client>,
}

impl PostgresStore {
    /// Connect to a loopback Postgres DSN and retain the client on a private runtime.
    pub fn connect(dsn: &str) -> Result<Self, StoreError> {
        require_loopback_postgres_dsn(dsn)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_io()
            .enable_time()
            .build()
            .map_err(|error| StoreError::Unavailable(error.to_string()))?;
        // `timeout` registers a timer when it is constructed, so it has to run
        // inside this runtime. Building it as a `block_on` argument panics with
        // "there is no reactor running".
        let (client, connection) = runtime
            .block_on(async {
                tokio::time::timeout(
                    POSTGRES_CONNECT_TIMEOUT,
                    tokio_postgres::connect(dsn, local_connector()),
                )
                .await
            })
            .map_err(|_| {
                StoreError::Unavailable("timed out connecting to loopback postgres".to_string())
            })?
            .map_err(map_db)?;
        runtime.spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            runtime,
            client: tokio::sync::Mutex::new(client),
        })
    }
}

impl ControlStore for PostgresStore {
    fn insert_org(&mut self, org: &OrgRecord) -> Result<(), StoreError> {
        let org_id = org.org_id.as_str();
        let name = org.display_name.as_str();
        let created_at = org.created_at;
        drive!(self, |client| async move {
            let transaction = client.transaction().await.map_err(map_db)?;
            transaction
                .execute(INSERT_ORG, &[&org_id, &name, &created_at])
                .await
                .map_err(map_db)?;
            insert_audit(
                &transaction,
                created_at,
                Some(org_id),
                "org.created",
                org_id,
                name,
            )
            .await?;
            transaction.commit().await.map_err(map_db)?;
            Ok(())
        })
    }

    fn insert_account(&mut self, account: &AccountRecord) -> Result<(), StoreError> {
        let account_id = account.account_id.as_str();
        let org_id = account.org_id.as_str();
        let username = account.username.as_str();
        let salt = account.password_salt.as_slice();
        let hash = account.password_hash.as_slice();
        let roles = join_roles(&account.roles);
        drive!(self, |client| async move {
            let transaction = client.transaction().await.map_err(map_db)?;
            transaction
                .execute(
                    INSERT_ACCOUNT,
                    &[&account_id, &org_id, &username, &salt, &hash, &roles],
                )
                .await
                .map_err(map_db)?;
            insert_audit(
                &transaction,
                0,
                Some(org_id),
                "account.created",
                account_id,
                username,
            )
            .await?;
            transaction.commit().await.map_err(map_db)?;
            Ok(())
        })
    }

    fn account_by_username(
        &self,
        org_id: &OrgId,
        username: &str,
    ) -> Result<Option<AccountRecord>, StoreError> {
        let org_id = org_id.as_str();
        drive!(self, |client| async move {
            let row = client
                .query_opt(SELECT_ACCOUNT, &[&org_id, &username])
                .await
                .map_err(map_db)?;
            row.map(account_from_row).transpose()
        })
    }

    fn insert_session(&mut self, session: &SessionRecord) -> Result<(), StoreError> {
        let session_id = session.session_id.as_str();
        let account_id = session.account_id.as_str();
        let org_id = session.org_id.as_str();
        let username = session.username.as_str();
        let roles = join_roles(&session.roles);
        let issued_at = session.issued_at;
        let expires_at = session.expires_at;
        let revoked = session.revoked;
        drive!(self, |client| async move {
            let transaction = client.transaction().await.map_err(map_db)?;
            transaction
                .execute(
                    INSERT_SESSION,
                    &[
                        &session_id,
                        &account_id,
                        &org_id,
                        &username,
                        &roles,
                        &issued_at,
                        &expires_at,
                        &revoked,
                    ],
                )
                .await
                .map_err(map_db)?;
            insert_audit(
                &transaction,
                issued_at,
                Some(org_id),
                "session.issued",
                session_id,
                username,
            )
            .await?;
            transaction.commit().await.map_err(map_db)?;
            Ok(())
        })
    }

    fn session(&self, session_id: &SessionId) -> Result<Option<SessionRecord>, StoreError> {
        let session_id = session_id.as_str();
        drive!(self, |client| async move {
            let row = client
                .query_opt(SELECT_SESSION, &[&session_id])
                .await
                .map_err(map_db)?;
            row.map(session_from_row).transpose()
        })
    }

    fn revoke_session(&mut self, session_id: &SessionId) -> Result<(), StoreError> {
        let session_id = session_id.as_str();
        drive!(self, |client| async move {
            let transaction = client.transaction().await.map_err(map_db)?;
            let row = transaction
                .query_opt(SELECT_SESSION, &[&session_id])
                .await
                .map_err(map_db)?;
            let Some(row) = row else {
                return Err(StoreError::NotFound);
            };
            let org_id: String = row.get(2);
            let issued_at: i64 = row.get(5);
            let updated = transaction
                .execute(REVOKE_SESSION, &[&session_id])
                .await
                .map_err(map_db)?;
            if updated == 0 {
                return Err(StoreError::NotFound);
            }
            insert_audit(
                &transaction,
                issued_at,
                Some(org_id.as_str()),
                "session.revoked",
                session_id,
                "revoked",
            )
            .await?;
            transaction.commit().await.map_err(map_db)?;
            Ok(())
        })
    }

    fn insert_enrollment(&mut self, record: &EnrollmentRecord) -> Result<(), StoreError> {
        let claims = &record.signed.claims;
        let token_id = claims.token_id.as_str();
        let org_id = claims.org_id.as_str();
        let device_id = claims.device_id.as_str();
        let public_key = claims.device_public_key.as_slice();
        let generation = i64_from_u64(claims.generation)?;
        let issued_at = claims.issued_at;
        let expires_at = claims.expires_at;
        let signature = record.signed.signature.as_slice();
        let revoked = record.revoked;
        let detail = format!("generation={generation}");
        drive!(self, |client| async move {
            let transaction = client.transaction().await.map_err(map_db)?;
            transaction
                .execute(
                    INSERT_ENROLLMENT,
                    &[
                        &token_id,
                        &org_id,
                        &device_id,
                        &public_key,
                        &generation,
                        &issued_at,
                        &expires_at,
                        &signature,
                        &revoked,
                    ],
                )
                .await
                .map_err(map_db)?;
            insert_audit(
                &transaction,
                issued_at,
                Some(org_id),
                "enrollment.issued",
                token_id,
                &detail,
            )
            .await?;
            transaction.commit().await.map_err(map_db)?;
            Ok(())
        })
    }

    fn enrollment(&self, token_id: &TokenId) -> Result<Option<EnrollmentRecord>, StoreError> {
        let token_id = token_id.as_str();
        drive!(self, |client| async move {
            let row = client
                .query_opt(SELECT_ENROLLMENT, &[&token_id])
                .await
                .map_err(map_db)?;
            row.map(enrollment_from_row).transpose()
        })
    }

    fn insert_lease(&mut self, record: &LeaseRecord) -> Result<(), StoreError> {
        let lease = &record.signed.lease;
        let lease_id = lease.lease_id.as_str();
        let org_id = lease.org_id.as_str();
        let device_id = lease.device_id.as_str();
        let tier = lease.tier.as_str();
        let scope = lease.scope.canonical();
        let generation = i64_from_u64(lease.generation)?;
        let issued_at = lease.issued_at;
        let expires_at = lease.expires_at;
        let signature = record.signed.signature.as_slice();
        let revoked = record.revoked;
        let detail = format!("tier={tier};generation={generation}");
        drive!(self, |client| async move {
            let transaction = client.transaction().await.map_err(map_db)?;
            transaction
                .execute(
                    INSERT_LEASE,
                    &[
                        &lease_id,
                        &org_id,
                        &device_id,
                        &tier,
                        &scope,
                        &generation,
                        &issued_at,
                        &expires_at,
                        &signature,
                        &revoked,
                    ],
                )
                .await
                .map_err(map_db)?;
            insert_audit(
                &transaction,
                issued_at,
                Some(org_id),
                "lease.issued",
                lease_id,
                &detail,
            )
            .await?;
            transaction.commit().await.map_err(map_db)?;
            Ok(())
        })
    }

    fn revocation_floor(
        &self,
        org_id: &OrgId,
        device_id: &DeviceId,
    ) -> Result<Option<u64>, StoreError> {
        let org_id = org_id.as_str();
        let device_id = device_id.as_str();
        drive!(self, |client| async move {
            let row = client
                .query_opt(SELECT_FLOOR, &[&org_id, &device_id])
                .await
                .map_err(map_db)?;
            match row {
                Some(row) => Ok(Some(u64_from_i64(row.get(0))?)),
                None => Ok(None),
            }
        })
    }

    fn raise_revocation_floor(
        &mut self,
        org_id: &OrgId,
        device_id: &DeviceId,
        through_generation: u64,
    ) -> Result<u64, StoreError> {
        let org_id = org_id.as_str();
        let device_id = device_id.as_str();
        let through = i64_from_u64(through_generation)?;
        drive!(self, |client| async move {
            let transaction = client.transaction().await.map_err(map_db)?;
            let row = transaction
                .query_one(UPSERT_FLOOR, &[&org_id, &device_id, &through])
                .await
                .map_err(map_db)?;
            let floor = u64_from_i64(row.get(0))?;
            let stored_floor = i64_from_u64(floor)?;
            transaction
                .execute(REVOKE_LEASES, &[&org_id, &device_id, &stored_floor])
                .await
                .map_err(map_db)?;
            let detail = format!("through={floor}");
            insert_audit(
                &transaction,
                0,
                Some(org_id),
                "lease.revoked",
                device_id,
                &detail,
            )
            .await?;
            transaction.commit().await.map_err(map_db)?;
            Ok(floor)
        })
    }

    fn lease_by_id(&self, lease_id: &LeaseId) -> Result<Option<LeaseRecord>, StoreError> {
        let lease_id = lease_id.as_str();
        drive!(self, |client| async move {
            let row = client
                .query_opt(SELECT_LEASE, &[&lease_id])
                .await
                .map_err(map_db)?;
            row.map(lease_from_row).transpose()
        })
    }

    fn has_any_org(&self) -> Result<bool, StoreError> {
        drive!(self, |client| async move {
            let row = client
                .query_one(SELECT_ORG_EXISTS, &[])
                .await
                .map_err(map_db)?;
            row.try_get(0).map_err(map_db)
        })
    }

    fn insert_org_and_account(
        &mut self,
        org: &OrgRecord,
        account: &AccountRecord,
    ) -> Result<(), StoreError> {
        if account.org_id != org.org_id {
            return Err(StoreError::Conflict);
        }
        let org_id = org.org_id.as_str();
        let name = org.display_name.as_str();
        let created_at = org.created_at;
        let account_id = account.account_id.as_str();
        let username = account.username.as_str();
        let salt = account.password_salt.as_slice();
        let hash = account.password_hash.as_slice();
        let roles = join_roles(&account.roles);
        drive!(self, |client| async move {
            let transaction = client.transaction().await.map_err(map_db)?;
            transaction
                .execute(INSERT_ORG, &[&org_id, &name, &created_at])
                .await
                .map_err(map_db)?;
            insert_audit(
                &transaction,
                created_at,
                Some(org_id),
                "org.created",
                org_id,
                name,
            )
            .await?;
            transaction
                .execute(
                    INSERT_ACCOUNT,
                    &[&account_id, &org_id, &username, &salt, &hash, &roles],
                )
                .await
                .map_err(map_db)?;
            insert_audit(
                &transaction,
                0,
                Some(org_id),
                "account.created",
                account_id,
                username,
            )
            .await?;
            transaction.commit().await.map_err(map_db)?;
            Ok(())
        })
    }
}

impl ControlStore for Arc<Mutex<PostgresStore>> {
    fn insert_org(&mut self, org: &OrgRecord) -> Result<(), StoreError> {
        forward(self, |store| store.insert_org(org))
    }

    fn insert_account(&mut self, account: &AccountRecord) -> Result<(), StoreError> {
        forward(self, |store| store.insert_account(account))
    }

    fn account_by_username(
        &self,
        org_id: &OrgId,
        username: &str,
    ) -> Result<Option<AccountRecord>, StoreError> {
        forward(self, |store| store.account_by_username(org_id, username))
    }

    fn insert_session(&mut self, session: &SessionRecord) -> Result<(), StoreError> {
        forward(self, |store| store.insert_session(session))
    }

    fn session(&self, session_id: &SessionId) -> Result<Option<SessionRecord>, StoreError> {
        forward(self, |store| store.session(session_id))
    }

    fn revoke_session(&mut self, session_id: &SessionId) -> Result<(), StoreError> {
        forward(self, |store| store.revoke_session(session_id))
    }

    fn insert_enrollment(&mut self, record: &EnrollmentRecord) -> Result<(), StoreError> {
        forward(self, |store| store.insert_enrollment(record))
    }

    fn enrollment(&self, token_id: &TokenId) -> Result<Option<EnrollmentRecord>, StoreError> {
        forward(self, |store| store.enrollment(token_id))
    }

    fn insert_lease(&mut self, record: &LeaseRecord) -> Result<(), StoreError> {
        forward(self, |store| store.insert_lease(record))
    }

    fn revocation_floor(
        &self,
        org_id: &OrgId,
        device_id: &DeviceId,
    ) -> Result<Option<u64>, StoreError> {
        forward(self, |store| store.revocation_floor(org_id, device_id))
    }

    fn raise_revocation_floor(
        &mut self,
        org_id: &OrgId,
        device_id: &DeviceId,
        through_generation: u64,
    ) -> Result<u64, StoreError> {
        forward(self, |store| {
            store.raise_revocation_floor(org_id, device_id, through_generation)
        })
    }

    fn lease_by_id(&self, lease_id: &LeaseId) -> Result<Option<LeaseRecord>, StoreError> {
        forward(self, |store| store.lease_by_id(lease_id))
    }

    fn has_any_org(&self) -> Result<bool, StoreError> {
        forward(self, |store| store.has_any_org())
    }

    fn insert_org_and_account(
        &mut self,
        org: &OrgRecord,
        account: &AccountRecord,
    ) -> Result<(), StoreError> {
        forward(self, |store| store.insert_org_and_account(org, account))
    }
}

fn forward<T>(
    store: &Arc<Mutex<PostgresStore>>,
    call: impl FnOnce(&mut PostgresStore) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let mut guard = store
        .lock()
        .map_err(|_| StoreError::Unavailable("postgres lock poisoned".into()))?;
    call(&mut guard)
}

async fn insert_audit(
    transaction: &tokio_postgres::Transaction<'_>,
    recorded_at: i64,
    org_id: Option<&str>,
    kind: &str,
    subject_id: &str,
    detail: &str,
) -> Result<(), StoreError> {
    transaction
        .execute(
            INSERT_AUDIT,
            &[&recorded_at, &org_id, &kind, &subject_id, &detail],
        )
        .await
        .map_err(map_db)?;
    Ok(())
}

fn account_from_row(row: tokio_postgres::Row) -> Result<AccountRecord, StoreError> {
    let salt: Vec<u8> = row.get(3);
    let hash: Vec<u8> = row.get(4);
    Ok(AccountRecord {
        account_id: AccountId::new(row.get::<_, String>(0)).map_err(|_| StoreError::Conflict)?,
        org_id: OrgId::new(row.get::<_, String>(1)).map_err(|_| StoreError::Conflict)?,
        username: row.get(2),
        password_salt: array_from(salt)?,
        password_hash: array_from(hash)?,
        roles: split_roles(&row.get::<_, String>(5)),
    })
}

fn session_from_row(row: tokio_postgres::Row) -> Result<SessionRecord, StoreError> {
    Ok(SessionRecord {
        session_id: SessionId::new(row.get::<_, String>(0)).map_err(|_| StoreError::Conflict)?,
        account_id: AccountId::new(row.get::<_, String>(1)).map_err(|_| StoreError::Conflict)?,
        org_id: OrgId::new(row.get::<_, String>(2)).map_err(|_| StoreError::Conflict)?,
        username: row.get(3),
        roles: split_roles(&row.get::<_, String>(4)),
        issued_at: row.get(5),
        expires_at: row.get(6),
        revoked: row.get(7),
    })
}

fn enrollment_from_row(row: tokio_postgres::Row) -> Result<EnrollmentRecord, StoreError> {
    let public_key: Vec<u8> = row.get(3);
    let signature: Vec<u8> = row.get(7);
    let claims = enki_proto::EnrollmentClaims {
        token_id: TokenId::new(row.get::<_, String>(0)).map_err(|_| StoreError::Conflict)?,
        org_id: OrgId::new(row.get::<_, String>(1)).map_err(|_| StoreError::Conflict)?,
        device_id: DeviceId::new(row.get::<_, String>(2)).map_err(|_| StoreError::Conflict)?,
        device_public_key: array_from(public_key)?,
        generation: u64_from_i64(row.get(4))?,
        issued_at: row.get(5),
        expires_at: row.get(6),
    };
    Ok(EnrollmentRecord {
        signed: SignedEnrollmentToken {
            claims,
            signature: array_from(signature)?,
        },
        revoked: row.get(8),
    })
}

fn lease_from_row(row: tokio_postgres::Row) -> Result<LeaseRecord, StoreError> {
    let signature: Vec<u8> = row.get(8);
    let lease = Lease {
        lease_id: LeaseId::new(row.get::<_, String>(0)).map_err(|_| StoreError::Conflict)?,
        org_id: OrgId::new(row.get::<_, String>(1)).map_err(|_| StoreError::Conflict)?,
        device_id: DeviceId::new(row.get::<_, String>(2)).map_err(|_| StoreError::Conflict)?,
        tier: parse_tier(&row.get::<_, String>(3))?,
        scope: parse_scope(&row.get::<_, String>(4))?,
        generation: u64_from_i64(row.get(5))?,
        issued_at: row.get(6),
        expires_at: row.get(7),
    };
    Ok(LeaseRecord {
        signed: SignedLease {
            lease,
            signature: array_from(signature)?,
        },
        revoked: row.get(9),
    })
}

fn parse_tier(text: &str) -> Result<Tier, StoreError> {
    match text {
        "T0" => Ok(Tier::T0),
        "T1" => Ok(Tier::T1),
        "T2" => Ok(Tier::T2),
        "T3" => Ok(Tier::T3),
        _ => Err(StoreError::Conflict),
    }
}

fn parse_scope(text: &str) -> Result<Scope, StoreError> {
    if text.is_empty() {
        return Ok(Scope::empty());
    }
    let mut capabilities = Vec::new();
    for part in text.split(',') {
        match part {
            "input" => capabilities.push(Capability::Input),
            "screen" => capabilities.push(Capability::Screen),
            _ => return Err(StoreError::Conflict),
        }
    }
    Ok(Scope::new(capabilities))
}

fn join_roles(roles: &[String]) -> String {
    roles.join(",")
}

fn split_roles(text: &str) -> Vec<String> {
    if text.is_empty() {
        Vec::new()
    } else {
        text.split(',').map(str::to_string).collect()
    }
}

fn array_from<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], StoreError> {
    bytes.try_into().map_err(|_| StoreError::Conflict)
}

fn i64_from_u64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Conflict)
}

fn u64_from_i64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Conflict)
}

fn local_connector() -> tokio_postgres::NoTls {
    tokio_postgres::NoTls
}

fn map_db(error: tokio_postgres::Error) -> StoreError {
    if let Some(db) = error.as_db_error() {
        if db.code() == &SqlState::UNIQUE_VIOLATION {
            return StoreError::Duplicate;
        }
        if db.code() == &SqlState::FOREIGN_KEY_VIOLATION {
            return StoreError::NotFound;
        }
        if db.code() == &SqlState::CHECK_VIOLATION {
            return StoreError::Conflict;
        }
    }
    StoreError::Unavailable(error.to_string())
}

fn dsn_host(dsn: &str) -> Option<String> {
    let trimmed = dsn.trim();
    if let Some(rest) = trimmed
        .strip_prefix("postgres://")
        .or_else(|| trimmed.strip_prefix("postgresql://"))
    {
        let after_user = rest.rsplit_once('@').map(|(_, host)| host).unwrap_or(rest);
        let host = after_user.split(['/', '?', ':']).next().unwrap_or("");
        if host.is_empty() {
            None
        } else {
            Some(host.to_string())
        }
    } else {
        for part in trimmed.split_whitespace() {
            if let Some(value) = part.strip_prefix("host=") {
                return Some(value.to_string());
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EnrollmentIssuer, LeaseIssuer, LocalIdentity};
    use enki_proto::IdentityProvider;

    #[test]
    fn loopback_dsn_is_required() {
        assert!(require_loopback_postgres_dsn("host=127.0.0.1 dbname=enki").is_ok());
        assert!(
            require_loopback_postgres_dsn("postgres://enki:secret@127.0.0.1:5432/enki").is_ok()
        );
        assert!(require_loopback_postgres_dsn("host=localhost dbname=enki").is_err());
        assert!(require_loopback_postgres_dsn("host=10.1.2.3 dbname=enki").is_err());
        assert!(require_loopback_postgres_dsn("postgres://enki@example.com/enki").is_err());
    }

    #[test]
    fn audit_statements_are_insert_only() {
        let audit: Vec<_> = postgres_statements()
            .iter()
            .filter(|sql| sql.to_ascii_lowercase().contains("audit_records"))
            .copied()
            .collect();
        assert_eq!(audit.len(), 1);
        let sql = audit[0].to_ascii_uppercase();
        assert!(sql.contains("INSERT"));
        assert!(!sql.contains("UPDATE"));
        assert!(!sql.contains("DELETE"));
    }

    #[test]
    fn statements_cover_identity_enrollment_and_leases() {
        let joined = postgres_statements().join("\n");
        for table in [
            "orgs",
            "accounts",
            "sessions",
            "enrollment_tokens",
            "leases",
            "revocation_floors",
            "audit_records",
        ] {
            assert!(joined.contains(table), "{table}");
        }
    }

    #[test]
    fn postgres_store_satisfies_the_control_plane_traits() {
        fn assert_store<T: ControlStore>() {}
        fn assert_identity<T: IdentityProvider>() {}
        assert_store::<PostgresStore>();
        assert_identity::<LocalIdentity<PostgresStore>>();
        fn assert_enrollment<S: ControlStore>(_: &EnrollmentIssuer<S>) {}
        fn assert_lease<S: ControlStore>(_: &LeaseIssuer<S>) {}
        let _ = assert_enrollment::<PostgresStore>;
        let _ = assert_lease::<PostgresStore>;
    }

    #[test]
    fn audit_migration_is_append_only() {
        let sql = crate::AUDIT_MIGRATION_SQL.to_ascii_lowercase();
        assert!(sql.contains("audit_records"));
        assert!(sql.contains("before update or delete"));
        assert!(sql.contains("before truncate"));
        assert!(sql.contains("revoke update, delete, truncate"));
        assert!(sql.contains("append-only"));
    }
}
