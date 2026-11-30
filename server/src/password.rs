//! Domain-separated password hash for the air-gapped bootstrap issuer.
//!
//! This is not a memory-hard KDF. It keeps the local issuer self-contained and
//! free of extra crates. A deployment KDF belongs in a follow-on ADR.

use sha2::{Digest, Sha256};

pub fn hash_password(salt: &[u8], password: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"enki-local-password-v1");
    hasher.update((salt.len() as u32).to_le_bytes());
    hasher.update(salt);
    hasher.update((password.len() as u32).to_le_bytes());
    hasher.update(password.as_bytes());
    hasher.finalize().into()
}

pub fn salt_for(org_id: &str, username: &str, n: u64) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"enki-local-salt-v1");
    hasher.update(org_id.as_bytes());
    hasher.update(username.as_bytes());
    hasher.update(n.to_le_bytes());
    let digest = hasher.finalize();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&digest[..16]);
    salt
}
