//! Per-org fixed-window limiter for rendezvous metadata and connection attempts.

use std::collections::HashMap;

use enki_proto::OrgId;

use crate::RelayError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    Rendezvous,
    Connection,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitPolicy {
    pub max_rendezvous: u32,
    pub max_connections: u32,
    pub window_secs: i64,
}

impl LimitPolicy {
    pub fn new(
        max_rendezvous: u32,
        max_connections: u32,
        window_secs: i64,
    ) -> Result<Self, RelayError> {
        if window_secs <= 0 {
            return Err(RelayError::InvalidPolicy);
        }
        Ok(Self {
            max_rendezvous,
            max_connections,
            window_secs,
        })
    }
}

#[derive(Clone, Debug)]
struct Counters {
    window_start: i64,
    rendezvous: u32,
    connections: u32,
}

/// Counts attempts per org. A denied attempt does not consume a slot.
#[derive(Clone, Debug)]
pub struct OrgRateLimiter {
    policy: LimitPolicy,
    buckets: HashMap<OrgId, Counters>,
}

impl OrgRateLimiter {
    pub fn new(policy: LimitPolicy) -> Self {
        Self {
            policy,
            buckets: HashMap::new(),
        }
    }

    pub fn admit_rendezvous(&mut self, org_id: &OrgId, now: i64) -> Result<(), RelayError> {
        self.admit(org_id, now, LimitKind::Rendezvous)
    }

    pub fn admit_connection(&mut self, org_id: &OrgId, now: i64) -> Result<(), RelayError> {
        self.admit(org_id, now, LimitKind::Connection)
    }

    fn admit(&mut self, org_id: &OrgId, now: i64, kind: LimitKind) -> Result<(), RelayError> {
        let policy = self.policy.clone();
        let bucket = self.buckets.entry(org_id.clone()).or_insert(Counters {
            window_start: now,
            rendezvous: 0,
            connections: 0,
        });
        if now.saturating_sub(bucket.window_start) >= policy.window_secs {
            bucket.window_start = now;
            bucket.rendezvous = 0;
            bucket.connections = 0;
        }
        let (used, max) = match kind {
            LimitKind::Rendezvous => (bucket.rendezvous, policy.max_rendezvous),
            LimitKind::Connection => (bucket.connections, policy.max_connections),
        };
        if used >= max {
            return Err(RelayError::RateLimited(kind));
        }
        match kind {
            LimitKind::Rendezvous => bucket.rendezvous += 1,
            LimitKind::Connection => bucket.connections += 1,
        }
        Ok(())
    }
}
