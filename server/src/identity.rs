//! Local [`IdentityProvider`](enki_proto::IdentityProvider).
//!
//! This type holds no enrollment key and no lease key. A session it mints cannot
//! be presented as a device enrollment token.

use enki_proto::{
    encode_hex, AccountId, AuthenticatedSession, Credentials, IdentityError, IdentityProvider,
    OrgId, OrgResolution, SessionId,
};

use crate::password::{hash_password, salt_for};
use crate::store::{AccountRecord, ControlStore, OrgRecord, SessionRecord, StoreError};

const DEFAULT_SESSION_TTL_SECS: i64 = 8 * 60 * 60;
/// 160 bits from the system CSPRNG. The id is not a counter.
const SESSION_ENTROPY_BYTES: usize = 20;

pub struct LocalIdentity<S> {
    store: S,
    now: i64,
    session_ttl_secs: i64,
    next_id: u64,
}

impl<S> LocalIdentity<S> {
    pub fn new(store: S) -> Self {
        Self {
            store,
            now: 0,
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            next_id: 1,
        }
    }

    pub fn set_time(&mut self, now: i64) {
        self.now = now;
    }

    pub fn set_session_ttl_secs(&mut self, ttl_secs: i64) {
        self.session_ttl_secs = ttl_secs;
    }
}

impl<S: ControlStore> LocalIdentity<S> {
    pub fn create_org(
        &mut self,
        org_id: OrgId,
        display_name: impl Into<String>,
        now: i64,
    ) -> Result<(), IdentityError> {
        self.store
            .insert_org(&OrgRecord {
                org_id,
                display_name: display_name.into(),
                created_at: now,
            })
            .map_err(map_store)
    }

    /// Create the org and its first admin account in one store transaction.
    ///
    /// The account id advances only after the store commits. A failure leaves
    /// no org, so bootstrap is not closed.
    pub fn create_org_with_admin(
        &mut self,
        org_id: OrgId,
        display_name: impl Into<String>,
        username: impl Into<String>,
        password: &str,
        now: i64,
    ) -> Result<AccountId, IdentityError> {
        let username = username.into();
        if username.is_empty() || password.is_empty() {
            return Err(IdentityError::Invalid);
        }
        let roles = normalize_roles(&["admin"])?;
        let next = self.next_id;
        let account_id =
            AccountId::new(format!("acct-{next:016x}")).map_err(|_| IdentityError::Invalid)?;
        let salt = salt_for(org_id.as_str(), &username, next);
        let org = OrgRecord {
            org_id: org_id.clone(),
            display_name: display_name.into(),
            created_at: now,
        };
        let account = AccountRecord {
            account_id: account_id.clone(),
            org_id,
            username,
            password_salt: salt,
            password_hash: hash_password(&salt, password),
            roles,
        };
        self.store
            .insert_org_and_account(&org, &account)
            .map_err(map_store)?;
        self.next_id = self.next_id.saturating_add(1);
        Ok(account_id)
    }

    pub fn create_account(
        &mut self,
        org_id: OrgId,
        username: impl Into<String>,
        password: &str,
    ) -> Result<AccountId, IdentityError> {
        self.create_account_with_roles(org_id, username, password, &["member"])
    }

    pub fn create_account_with_roles(
        &mut self,
        org_id: OrgId,
        username: impl Into<String>,
        password: &str,
        roles: &[&str],
    ) -> Result<AccountId, IdentityError> {
        let username = username.into();
        let roles = normalize_roles(roles)?;
        let next = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let account_id =
            AccountId::new(format!("acct-{next:016x}")).map_err(|_| IdentityError::Invalid)?;
        let salt = salt_for(org_id.as_str(), &username, next);
        let record = AccountRecord {
            account_id: account_id.clone(),
            org_id,
            username,
            password_salt: salt,
            password_hash: hash_password(&salt, password),
            roles,
        };
        self.store.insert_account(&record).map_err(map_store)?;
        Ok(account_id)
    }

    pub fn has_any_org(&self) -> Result<bool, IdentityError> {
        self.store.has_any_org().map_err(map_store)
    }

    /// A session that is stored, not revoked, and not expired at `now`.
    pub fn live_session(
        &self,
        session_id: &SessionId,
        now: i64,
    ) -> Result<SessionRecord, IdentityError> {
        let Some(record) = self.store.session(session_id).map_err(map_store)? else {
            return Err(IdentityError::UnknownSession);
        };
        if record.revoked {
            return Err(IdentityError::Revoked);
        }
        if now >= record.expires_at {
            return Err(IdentityError::Expired);
        }
        Ok(record)
    }

    pub fn session_record(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionRecord>, IdentityError> {
        self.store.session(session_id).map_err(map_store)
    }
}

impl<S: ControlStore> IdentityProvider for LocalIdentity<S> {
    fn authenticate(
        &mut self,
        credentials: &Credentials,
    ) -> Result<AuthenticatedSession, IdentityError> {
        self.now = credentials.now;
        let Some(account) = self
            .store
            .account_by_username(&credentials.org_id, &credentials.username)
            .map_err(map_store)?
        else {
            return Err(IdentityError::BadCredentials);
        };
        let hash = hash_password(&account.password_salt, &credentials.password);
        if hash != account.password_hash {
            return Err(IdentityError::BadCredentials);
        }
        let session_id = random_session_id()?;
        let issued_at = credentials.now;
        let expires_at = issued_at.saturating_add(self.session_ttl_secs);
        let record = SessionRecord {
            session_id: session_id.clone(),
            account_id: account.account_id.clone(),
            org_id: account.org_id.clone(),
            username: account.username.clone(),
            roles: account.roles.clone(),
            issued_at,
            expires_at,
            revoked: false,
        };
        self.store.insert_session(&record).map_err(map_store)?;
        Ok(AuthenticatedSession {
            session_id,
            org_id: account.org_id,
            account_id: account.account_id,
            issued_at,
            expires_at,
        })
    }

    fn resolve_org(&self, session: &AuthenticatedSession) -> Result<OrgResolution, IdentityError> {
        let Some(record) = self.store.session(&session.session_id).map_err(map_store)? else {
            return Err(IdentityError::UnknownSession);
        };
        if record.revoked {
            return Err(IdentityError::Revoked);
        }
        if self.now >= record.expires_at {
            return Err(IdentityError::Expired);
        }
        if record.org_id != session.org_id || record.account_id != session.account_id {
            return Err(IdentityError::BadCredentials);
        }
        Ok(OrgResolution {
            org_id: record.org_id,
            account_id: record.account_id,
            username: record.username,
            roles: record.roles,
        })
    }

    fn revoke(&mut self, session_id: &SessionId) -> Result<(), IdentityError> {
        self.store.revoke_session(session_id).map_err(map_store)
    }
}

fn random_session_id() -> Result<SessionId, IdentityError> {
    let mut bytes = [0u8; SESSION_ENTROPY_BYTES];
    getrandom::getrandom(&mut bytes).map_err(|_| IdentityError::Unavailable)?;
    SessionId::new(format!("sess-{}", encode_hex(&bytes))).map_err(|_| IdentityError::Invalid)
}

fn normalize_roles(roles: &[&str]) -> Result<Vec<String>, IdentityError> {
    if roles.is_empty() || roles.len() > 8 {
        return Err(IdentityError::Invalid);
    }
    let mut out = Vec::with_capacity(roles.len());
    for role in roles {
        if !valid_role(role) || out.iter().any(|existing| existing == role) {
            return Err(IdentityError::Invalid);
        }
        out.push((*role).to_string());
    }
    Ok(out)
}

fn valid_role(role: &str) -> bool {
    (1..=32).contains(&role.len())
        && role
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn map_store(error: StoreError) -> IdentityError {
    match error {
        StoreError::Duplicate | StoreError::Conflict => IdentityError::Conflict,
        StoreError::NotFound => IdentityError::NotFound,
        StoreError::Unavailable(_) => IdentityError::Unavailable,
    }
}
