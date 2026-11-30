//! Org-held recording envelopes (ADR-001 launch gate 1).
//!
//! The agent seals each chunk to the org X25519 public key. The relay and the
//! control plane only ever see the opaque bytes from [`SealedRecording::to_opaque_bytes`].
//! [`open_recording`] is the org-side helper: it needs the org private key, which
//! never enters the relay or the control plane.
//!
//! Each chunk uses a fresh X25519 secret derived from the caller-supplied seed and
//! the chunk index. The AEAD key is SHA-256 over a domain label, the shared secret,
//! and both public keys. ChaCha20-Poly1305 authenticates the header as additional
//! data, with the chunk index as the nonce. A reused seed still produces a distinct
//! ephemeral key per chunk index.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::id::{DeviceId, OrgId, RendezvousId};

/// Largest plaintext a recording chunk may carry.
pub const MAX_RECORDING_CHUNK_LEN: usize = 1024 * 1024;

const MAGIC: &[u8; 8] = b"ENKREC01";
const TAG_LEN: usize = 16;
const KEY_DOMAIN: &[u8] = b"enki-recording-key-v1";
const EPHEMERAL_DOMAIN: &[u8] = b"enki-recording-ephemeral-v1";

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum RecordingError {
    #[error("recording ciphertext did not verify")]
    Authentication,
    #[error("recording envelope was malformed")]
    Malformed,
    #[error("recording key agreement was degenerate")]
    Degenerate,
}

/// Org X25519 public key. Agents may hold this. It does not decrypt.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecordingPublicKey(pub(crate) [u8; 32]);

impl RecordingPublicKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for RecordingPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("RecordingPublicKey")
            .field(&hex_prefix(&self.0))
            .finish()
    }
}

/// Org X25519 private key. Drop zeroes the seed. Relay and server code do not construct this.
pub struct RecordingSecretKey([u8; 32]);

impl RecordingSecretKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(seed)
    }

    pub fn public_key(&self) -> RecordingPublicKey {
        let secret = StaticSecret::from(self.0);
        RecordingPublicKey(PublicKey::from(&secret).to_bytes())
    }

    /// Decrypt one sealed chunk. Fails closed on a wrong key or a broken tag.
    pub fn open(&self, sealed: &SealedRecording) -> Result<OpenedRecording, RecordingError> {
        open_with_secret(self, sealed)
    }

    /// Parse opaque relay bytes and decrypt them. This is the org-side helper.
    pub fn open_opaque_bytes(&self, bytes: &[u8]) -> Result<OpenedRecording, RecordingError> {
        let sealed = SealedRecording::from_opaque_bytes(bytes)?;
        self.open(&sealed)
    }
}

impl Drop for RecordingSecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for RecordingSecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecordingSecretKey(<redacted>)")
    }
}

/// Routing fields bound into the AEAD header. They are not secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingHeader {
    pub org_id: OrgId,
    pub device_id: DeviceId,
    pub session_id: RendezvousId,
    pub chunk_index: u64,
    pub ephemeral_public: [u8; 32],
}

/// Plaintext recovered by the org. Debug output records the length only.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenedRecording {
    pub header: RecordingHeader,
    pub plaintext: Vec<u8>,
}

impl fmt::Debug for OpenedRecording {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedRecording")
            .field("header", &self.header)
            .field("plaintext_len", &self.plaintext.len())
            .finish()
    }
}

/// Ciphertext envelope. The plaintext is not retained.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedRecording {
    header: RecordingHeader,
    ciphertext: Vec<u8>,
}

impl SealedRecording {
    pub fn header(&self) -> &RecordingHeader {
        &self.header
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    pub fn to_opaque_bytes(&self) -> Vec<u8> {
        encode(self)
    }

    pub fn from_opaque_bytes(bytes: &[u8]) -> Result<Self, RecordingError> {
        decode(bytes)
    }
}

impl fmt::Debug for SealedRecording {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedRecording")
            .field("header", &self.header)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Fields the agent seals. The ephemeral seed is not written to the envelope.
pub struct RecordingChunk<'a> {
    pub org_id: &'a OrgId,
    pub device_id: &'a DeviceId,
    pub session_id: &'a RendezvousId,
    pub chunk_index: u64,
    pub plaintext: &'a [u8],
    pub ephemeral_seed: &'a [u8; 32],
}

/// Seal `chunk` to `recipient`. The same seed and chunk index seal the same bytes.
pub fn seal_recording(
    recipient: &RecordingPublicKey,
    chunk: RecordingChunk<'_>,
) -> Result<SealedRecording, RecordingError> {
    if chunk.plaintext.len() > MAX_RECORDING_CHUNK_LEN {
        return Err(RecordingError::Malformed);
    }
    let ephemeral = ephemeral_secret(chunk.ephemeral_seed, chunk.chunk_index);
    let ephemeral_public = PublicKey::from(&ephemeral).to_bytes();
    let shared = agree(&ephemeral, &recipient.0)?;
    let header = RecordingHeader {
        org_id: chunk.org_id.clone(),
        device_id: chunk.device_id.clone(),
        session_id: chunk.session_id.clone(),
        chunk_index: chunk.chunk_index,
        ephemeral_public,
    };
    let aad = header_aad(&header);
    let mut key = derive_key(&shared, &ephemeral_public, &recipient.0);
    let ciphertext = aead_seal(&key, chunk.chunk_index, &aad, chunk.plaintext);
    key.zeroize();
    let ciphertext = ciphertext?;
    Ok(SealedRecording { header, ciphertext })
}

/// Org-side decryption of opaque envelope bytes.
pub fn open_recording(
    org_secret: &RecordingSecretKey,
    bytes: &[u8],
) -> Result<OpenedRecording, RecordingError> {
    org_secret.open_opaque_bytes(bytes)
}

fn open_with_secret(
    org_secret: &RecordingSecretKey,
    sealed: &SealedRecording,
) -> Result<OpenedRecording, RecordingError> {
    let secret = StaticSecret::from(org_secret.0);
    let org_public = PublicKey::from(&secret).to_bytes();
    let shared = agree(&secret, &sealed.header.ephemeral_public)?;
    let aad = header_aad(&sealed.header);
    let mut key = derive_key(&shared, &sealed.header.ephemeral_public, &org_public);
    let plaintext = aead_open(&key, sealed.header.chunk_index, &aad, &sealed.ciphertext);
    key.zeroize();
    Ok(OpenedRecording {
        header: sealed.header.clone(),
        plaintext: plaintext?,
    })
}

fn ephemeral_secret(seed: &[u8; 32], chunk_index: u64) -> StaticSecret {
    let mut hasher = Sha256::new();
    hasher.update(EPHEMERAL_DOMAIN);
    hasher.update(seed);
    hasher.update(chunk_index.to_le_bytes());
    let mut digest: [u8; 32] = hasher.finalize().into();
    let secret = StaticSecret::from(digest);
    digest.zeroize();
    secret
}

fn agree(secret: &StaticSecret, peer_public: &[u8; 32]) -> Result<[u8; 32], RecordingError> {
    let peer = PublicKey::from(*peer_public);
    let shared = secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(RecordingError::Degenerate);
    }
    Ok(shared.to_bytes())
}

fn derive_key(shared: &[u8; 32], ephemeral_public: &[u8; 32], org_public: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(KEY_DOMAIN);
    hasher.update(shared);
    hasher.update(ephemeral_public);
    hasher.update(org_public);
    hasher.finalize().into()
}

fn aead_seal(
    key: &[u8; 32],
    chunk_index: u64,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, RecordingError> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| RecordingError::Malformed)?;
    let nonce_bytes = nonce_for(chunk_index);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| RecordingError::Authentication)
}

fn aead_open(
    key: &[u8; 32],
    chunk_index: u64,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, RecordingError> {
    if !(TAG_LEN..=MAX_RECORDING_CHUNK_LEN + TAG_LEN).contains(&ciphertext.len()) {
        return Err(RecordingError::Malformed);
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| RecordingError::Malformed)?;
    let nonce_bytes = nonce_for(chunk_index);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| RecordingError::Authentication)
}

fn nonce_for(chunk_index: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&chunk_index.to_le_bytes());
    nonce
}

fn header_aad(header: &RecordingHeader) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&header.ephemeral_public);
    out.extend_from_slice(&header.chunk_index.to_le_bytes());
    push_token(&mut out, header.org_id.as_str());
    push_token(&mut out, header.device_id.as_str());
    push_token(&mut out, header.session_id.as_str());
    out
}

fn encode(sealed: &SealedRecording) -> Vec<u8> {
    let mut out = header_aad(&sealed.header);
    let len = u32::try_from(sealed.ciphertext.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&sealed.ciphertext);
    out
}

fn decode(bytes: &[u8]) -> Result<SealedRecording, RecordingError> {
    let mut cursor = Cursor { bytes, pos: 0 };
    let magic = cursor.take(MAGIC.len())?;
    if magic != MAGIC {
        return Err(RecordingError::Malformed);
    }
    let mut ephemeral_public = [0u8; 32];
    ephemeral_public.copy_from_slice(cursor.take(32)?);
    let mut chunk_bytes = [0u8; 8];
    chunk_bytes.copy_from_slice(cursor.take(8)?);
    let chunk_index = u64::from_le_bytes(chunk_bytes);
    let org_id = OrgId::new(cursor.token()?).map_err(|_| RecordingError::Malformed)?;
    let device_id = DeviceId::new(cursor.token()?).map_err(|_| RecordingError::Malformed)?;
    let session_id = RendezvousId::new(cursor.token()?).map_err(|_| RecordingError::Malformed)?;
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(cursor.take(4)?);
    let len =
        usize::try_from(u32::from_le_bytes(len_bytes)).map_err(|_| RecordingError::Malformed)?;
    if !(TAG_LEN..=MAX_RECORDING_CHUNK_LEN + TAG_LEN).contains(&len) {
        return Err(RecordingError::Malformed);
    }
    let ciphertext = cursor.take(len)?.to_vec();
    if cursor.pos != bytes.len() {
        return Err(RecordingError::Malformed);
    }
    Ok(SealedRecording {
        header: RecordingHeader {
            org_id,
            device_id,
            session_id,
            chunk_index,
            ephemeral_public,
        },
        ciphertext,
    })
}

fn push_token(out: &mut Vec<u8>, value: &str) {
    let len = u8::try_from(value.len()).unwrap_or(u8::MAX);
    out.push(len);
    out.extend_from_slice(value.as_bytes());
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], RecordingError> {
        let end = self.pos.checked_add(len).ok_or(RecordingError::Malformed)?;
        if end > self.bytes.len() {
            return Err(RecordingError::Malformed);
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn token(&mut self) -> Result<&'a str, RecordingError> {
        let len = usize::from(*self.take(1)?.first().ok_or(RecordingError::Malformed)?);
        if len == 0 || len > 64 {
            return Err(RecordingError::Malformed);
        }
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes).map_err(|_| RecordingError::Malformed)
    }
}

fn hex_prefix(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let shown = bytes.len().min(4);
    let mut out = String::with_capacity(shown * 2 + 1);
    for byte in &bytes[..shown] {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORG_SEED: [u8; 32] = [7u8; 32];
    const OTHER_SEED: [u8; 32] = [8u8; 32];
    const EPHEMERAL: [u8; 32] = [9u8; 32];
    const MARKER: &[u8] = b"ENKI-RECORDING-PLAINTEXT-MARKER";

    fn org() -> OrgId {
        OrgId::new("acme").unwrap()
    }

    fn device() -> DeviceId {
        DeviceId::new("device-1").unwrap()
    }

    fn session() -> RendezvousId {
        RendezvousId::new("sess-1").unwrap()
    }

    fn seal_to(
        recipient: &RecordingPublicKey,
        chunk_index: u64,
        plaintext: &[u8],
    ) -> SealedRecording {
        seal_recording(
            recipient,
            RecordingChunk {
                org_id: &org(),
                device_id: &device(),
                session_id: &session(),
                chunk_index,
                plaintext,
                ephemeral_seed: &EPHEMERAL,
            },
        )
        .unwrap()
    }

    #[test]
    fn org_private_key_decrypts_and_a_wrong_key_fails() {
        let org_key = RecordingSecretKey::from_seed(ORG_SEED);
        let sealed = seal_to(&org_key.public_key(), 3, MARKER);
        let opened = open_recording(&org_key, &sealed.to_opaque_bytes()).unwrap();
        assert_eq!(opened.plaintext, MARKER);
        assert_eq!(opened.header.org_id, org());
        assert_eq!(opened.header.device_id, device());
        assert_eq!(opened.header.session_id, session());
        assert_eq!(opened.header.chunk_index, 3);
        assert!(!format!("{sealed:?}").contains("PLAINTEXT-MARKER"));
        assert!(!format!("{opened:?}").contains("PLAINTEXT-MARKER"));
        assert!(!format!("{org_key:?}").contains(&format!("{:?}", &ORG_SEED[0..4])));

        let wrong = RecordingSecretKey::from_seed(OTHER_SEED);
        assert_ne!(wrong.public_key(), org_key.public_key());
        assert_eq!(
            open_recording(&wrong, &sealed.to_opaque_bytes()),
            Err(RecordingError::Authentication)
        );
    }

    #[test]
    fn tampered_ciphertext_or_header_fails_aead() {
        let org_key = RecordingSecretKey::from_seed(ORG_SEED);
        let sealed = seal_to(&org_key.public_key(), 4, MARKER);
        let bytes = sealed.to_opaque_bytes();

        let mut ciphertext = bytes.clone();
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0x5a;
        assert_eq!(
            open_recording(&org_key, &ciphertext),
            Err(RecordingError::Authentication)
        );

        let mut header = bytes.clone();
        header[8] ^= 0x01;
        assert_eq!(
            open_recording(&org_key, &header),
            Err(RecordingError::Authentication)
        );

        let mut chunk = bytes;
        chunk[40] ^= 0x01;
        assert_eq!(
            open_recording(&org_key, &chunk),
            Err(RecordingError::Authentication)
        );
    }

    #[test]
    fn the_same_seed_is_deterministic_and_chunk_index_diversifies_it() {
        let public = RecordingSecretKey::from_seed(ORG_SEED).public_key();
        let first = seal_to(&public, 1, b"one");
        let again = seal_to(&public, 1, b"one");
        assert_eq!(first.to_opaque_bytes(), again.to_opaque_bytes());
        let other = seal_to(&public, 2, b"one");
        assert_ne!(
            first.header().ephemeral_public,
            other.header().ephemeral_public
        );
        assert_ne!(first.ciphertext(), other.ciphertext());
    }

    #[test]
    fn truncated_or_retagged_envelopes_are_rejected() {
        let org_key = RecordingSecretKey::from_seed(ORG_SEED);
        let bytes = seal_to(&org_key.public_key(), 0, b"a").to_opaque_bytes();
        assert_eq!(
            open_recording(&org_key, &bytes[..bytes.len() - 1]),
            Err(RecordingError::Malformed)
        );
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(
            open_recording(&org_key, &extra),
            Err(RecordingError::Malformed)
        );
        let mut magic = bytes;
        magic[0] ^= 0xff;
        assert_eq!(
            open_recording(&org_key, &magic),
            Err(RecordingError::Malformed)
        );
    }
}
