//! In-memory [`ControlStore`](crate::ControlStore). Unit tests use this instead of Postgres.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use enki_proto::{DeviceId, LeaseId, OrgId, SessionId, TokenId};

use crate::store::{
    AccountRecord, ControlStore, EnrollmentRecord, LeaseRecord, OrgRecord, SessionRecord,
    StoreError,
};

#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    orgs: HashMap<OrgId, OrgRecord>,
    accounts: HashMap<enki_proto::AccountId, AccountRecord>,
    accounts_by_name: HashMap<(OrgId, String), enki_proto::AccountId>,
    sessions: HashMap<SessionId, SessionRecord>,
    enrollments: HashMap<TokenId, EnrollmentRecord>,
    enrollment_generations: HashMap<(OrgId, DeviceId, u64), TokenId>,
    leases: HashMap<LeaseId, LeaseRecord>,
    lease_generations: HashMap<(OrgId, DeviceId, u64), LeaseId>,
    revocation_floors: HashMap<(OrgId, DeviceId), u64>,
    /// When set, the next atomic bootstrap fails after the org is staged.
    #[cfg(test)]
    fail_next_account: bool,
}

impl ControlStore for MemoryStore {
    fn insert_org(&mut self, org: &OrgRecord) -> Result<(), StoreError> {
        if self.orgs.contains_key(&org.org_id) {
            return Err(StoreError::Duplicate);
        }
        self.orgs.insert(org.org_id.clone(), org.clone());
        Ok(())
    }

    fn insert_account(&mut self, account: &AccountRecord) -> Result<(), StoreError> {
        if !self.orgs.contains_key(&account.org_id) {
            return Err(StoreError::NotFound);
        }
        let name_key = (account.org_id.clone(), account.username.clone());
        if self.accounts_by_name.contains_key(&name_key)
            || self.accounts.contains_key(&account.account_id)
        {
            return Err(StoreError::Duplicate);
        }
        self.accounts_by_name
            .insert(name_key, account.account_id.clone());
        self.accounts
            .insert(account.account_id.clone(), account.clone());
        Ok(())
    }

    fn account_by_username(
        &self,
        org_id: &OrgId,
        username: &str,
    ) -> Result<Option<AccountRecord>, StoreError> {
        let Some(account_id) = self
            .accounts_by_name
            .get(&(org_id.clone(), username.to_string()))
        else {
            return Ok(None);
        };
        Ok(self.accounts.get(account_id).cloned())
    }

    fn insert_session(&mut self, session: &SessionRecord) -> Result<(), StoreError> {
        if !self.accounts.contains_key(&session.account_id) {
            return Err(StoreError::NotFound);
        }
        if self.sessions.contains_key(&session.session_id) {
            return Err(StoreError::Duplicate);
        }
        self.sessions
            .insert(session.session_id.clone(), session.clone());
        Ok(())
    }

    fn session(&self, session_id: &SessionId) -> Result<Option<SessionRecord>, StoreError> {
        Ok(self.sessions.get(session_id).cloned())
    }

    fn revoke_session(&mut self, session_id: &SessionId) -> Result<(), StoreError> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or(StoreError::NotFound)?;
        session.revoked = true;
        Ok(())
    }

    fn insert_enrollment(&mut self, record: &EnrollmentRecord) -> Result<(), StoreError> {
        let claims = &record.signed.claims;
        if !self.orgs.contains_key(&claims.org_id) {
            return Err(StoreError::NotFound);
        }
        let generation_key = (
            claims.org_id.clone(),
            claims.device_id.clone(),
            claims.generation,
        );
        if self.enrollments.contains_key(&claims.token_id)
            || self.enrollment_generations.contains_key(&generation_key)
        {
            return Err(StoreError::Duplicate);
        }
        self.enrollment_generations
            .insert(generation_key, claims.token_id.clone());
        self.enrollments
            .insert(claims.token_id.clone(), record.clone());
        Ok(())
    }

    fn enrollment(&self, token_id: &TokenId) -> Result<Option<EnrollmentRecord>, StoreError> {
        Ok(self.enrollments.get(token_id).cloned())
    }

    fn insert_lease(&mut self, record: &LeaseRecord) -> Result<(), StoreError> {
        let lease = &record.signed.lease;
        if !self.orgs.contains_key(&lease.org_id) {
            return Err(StoreError::NotFound);
        }
        let generation_key = (
            lease.org_id.clone(),
            lease.device_id.clone(),
            lease.generation,
        );
        if self.leases.contains_key(&lease.lease_id)
            || self.lease_generations.contains_key(&generation_key)
        {
            return Err(StoreError::Duplicate);
        }
        self.lease_generations
            .insert(generation_key, lease.lease_id.clone());
        self.leases.insert(lease.lease_id.clone(), record.clone());
        Ok(())
    }

    fn revocation_floor(
        &self,
        org_id: &OrgId,
        device_id: &DeviceId,
    ) -> Result<Option<u64>, StoreError> {
        Ok(self
            .revocation_floors
            .get(&(org_id.clone(), device_id.clone()))
            .copied())
    }

    fn raise_revocation_floor(
        &mut self,
        org_id: &OrgId,
        device_id: &DeviceId,
        through_generation: u64,
    ) -> Result<u64, StoreError> {
        if !self.orgs.contains_key(org_id) {
            return Err(StoreError::NotFound);
        }
        let key = (org_id.clone(), device_id.clone());
        let next = match self.revocation_floors.get(&key).copied() {
            Some(current) => current.max(through_generation),
            None => through_generation,
        };
        self.revocation_floors.insert(key, next);
        for lease in self.leases.values_mut() {
            let body = &lease.signed.lease;
            if body.org_id == *org_id && body.device_id == *device_id && body.generation <= next {
                lease.revoked = true;
            }
        }
        Ok(next)
    }

    fn lease_by_id(&self, lease_id: &LeaseId) -> Result<Option<LeaseRecord>, StoreError> {
        Ok(self.leases.get(lease_id).cloned())
    }

    fn has_any_org(&self) -> Result<bool, StoreError> {
        Ok(!self.orgs.is_empty())
    }

    fn insert_org_and_account(
        &mut self,
        org: &OrgRecord,
        account: &AccountRecord,
    ) -> Result<(), StoreError> {
        if account.org_id != org.org_id {
            return Err(StoreError::Conflict);
        }
        self.insert_org(org)?;
        if let Err(error) = self.insert_bootstrap_account(account) {
            self.orgs.remove(&org.org_id);
            return Err(error);
        }
        Ok(())
    }
}

impl MemoryStore {
    fn insert_bootstrap_account(&mut self, account: &AccountRecord) -> Result<(), StoreError> {
        #[cfg(test)]
        if self.fail_next_account {
            self.fail_next_account = false;
            return Err(StoreError::Unavailable(
                "injected account insert failure".into(),
            ));
        }
        self.insert_account(account)
    }

    /// Fail the next atomic bootstrap after the org row is staged, then roll it back.
    #[cfg(test)]
    pub(crate) fn fail_next_account_insert(&mut self) {
        self.fail_next_account = true;
    }
}

impl<S> ControlStore for Rc<RefCell<S>>
where
    S: ControlStore,
{
    fn insert_org(&mut self, org: &OrgRecord) -> Result<(), StoreError> {
        self.borrow_mut().insert_org(org)
    }

    fn insert_account(&mut self, account: &AccountRecord) -> Result<(), StoreError> {
        self.borrow_mut().insert_account(account)
    }

    fn account_by_username(
        &self,
        org_id: &OrgId,
        username: &str,
    ) -> Result<Option<AccountRecord>, StoreError> {
        self.borrow().account_by_username(org_id, username)
    }

    fn insert_session(&mut self, session: &SessionRecord) -> Result<(), StoreError> {
        self.borrow_mut().insert_session(session)
    }

    fn session(&self, session_id: &SessionId) -> Result<Option<SessionRecord>, StoreError> {
        self.borrow().session(session_id)
    }

    fn revoke_session(&mut self, session_id: &SessionId) -> Result<(), StoreError> {
        self.borrow_mut().revoke_session(session_id)
    }

    fn insert_enrollment(&mut self, record: &EnrollmentRecord) -> Result<(), StoreError> {
        self.borrow_mut().insert_enrollment(record)
    }

    fn enrollment(&self, token_id: &TokenId) -> Result<Option<EnrollmentRecord>, StoreError> {
        self.borrow().enrollment(token_id)
    }

    fn insert_lease(&mut self, record: &LeaseRecord) -> Result<(), StoreError> {
        self.borrow_mut().insert_lease(record)
    }

    fn revocation_floor(
        &self,
        org_id: &OrgId,
        device_id: &DeviceId,
    ) -> Result<Option<u64>, StoreError> {
        self.borrow().revocation_floor(org_id, device_id)
    }

    fn raise_revocation_floor(
        &mut self,
        org_id: &OrgId,
        device_id: &DeviceId,
        through_generation: u64,
    ) -> Result<u64, StoreError> {
        self.borrow_mut()
            .raise_revocation_floor(org_id, device_id, through_generation)
    }

    fn lease_by_id(&self, lease_id: &LeaseId) -> Result<Option<LeaseRecord>, StoreError> {
        self.borrow().lease_by_id(lease_id)
    }

    fn has_any_org(&self) -> Result<bool, StoreError> {
        self.borrow().has_any_org()
    }

    fn insert_org_and_account(
        &mut self,
        org: &OrgRecord,
        account: &AccountRecord,
    ) -> Result<(), StoreError> {
        self.borrow_mut().insert_org_and_account(org, account)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use enki_proto::{AccountId, OrgId};

    fn org(id: &str, name: &str) -> OrgRecord {
        OrgRecord {
            org_id: OrgId::new(id).unwrap(),
            display_name: name.to_string(),
            created_at: 1,
        }
    }

    fn account(org_id: &str, account_id: &str, username: &str) -> AccountRecord {
        AccountRecord {
            account_id: AccountId::new(account_id).unwrap(),
            org_id: OrgId::new(org_id).unwrap(),
            username: username.to_string(),
            password_salt: [1u8; 16],
            password_hash: [2u8; 32],
            roles: vec!["admin".to_string()],
        }
    }

    #[test]
    fn a_failed_account_insert_rolls_the_org_back() {
        let mut store = MemoryStore::default();
        store
            .insert_org_and_account(
                &org("acme", "Acme"),
                &account("acme", "acct-0000000000000001", "ada"),
            )
            .unwrap();
        let error = store
            .insert_org_and_account(
                &org("other", "Other"),
                &account("other", "acct-0000000000000001", "grace"),
            )
            .unwrap_err();
        assert_eq!(error, StoreError::Duplicate);
        store.insert_org(&org("other", "Other")).unwrap();
    }

    #[test]
    fn a_mismatched_account_does_not_insert_the_org() {
        let mut store = MemoryStore::default();
        let error = store
            .insert_org_and_account(
                &org("acme", "Acme"),
                &account("other", "acct-0000000000000001", "ada"),
            )
            .unwrap_err();
        assert_eq!(error, StoreError::Conflict);
        assert!(!store.has_any_org().unwrap());
    }
}
