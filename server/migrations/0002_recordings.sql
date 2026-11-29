-- ENKI local control plane, migration 0002.
-- Ciphertext-only session recordings. The envelope column holds opaque bytes.
-- The org recording private key is not stored here.

BEGIN;

CREATE TABLE recording_envelopes (
    envelope_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs (org_id),
    session_id TEXT NOT NULL,
    chunk_index BIGINT NOT NULL CHECK (chunk_index >= 0),
    ciphertext BYTEA NOT NULL
);

COMMIT;
