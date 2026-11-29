-- ENKI local control plane, migration 0001.
-- Postgres is the system of record for orgs, sessions, device enrollment, and leases.
-- The library ships this schema and a matching in-memory store. It does not open a connection.

BEGIN;

CREATE TABLE orgs (
    org_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    created_at BIGINT NOT NULL
);

CREATE TABLE accounts (
    account_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs (org_id),
    username TEXT NOT NULL,
    password_salt BYTEA NOT NULL,
    password_hash BYTEA NOT NULL,
    roles TEXT NOT NULL,
    UNIQUE (org_id, username)
);

CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts (account_id),
    org_id TEXT NOT NULL REFERENCES orgs (org_id),
    username TEXT NOT NULL,
    roles TEXT NOT NULL,
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE enrollment_tokens (
    token_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs (org_id),
    device_id TEXT NOT NULL,
    device_public_key BYTEA NOT NULL,
    generation BIGINT NOT NULL CHECK (generation >= 0),
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    signature BYTEA NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (org_id, device_id, generation)
);

CREATE TABLE leases (
    lease_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs (org_id),
    device_id TEXT NOT NULL,
    tier TEXT NOT NULL CHECK (tier IN ('T0', 'T1', 'T2', 'T3')),
    scope TEXT NOT NULL,
    generation BIGINT NOT NULL CHECK (generation >= 0),
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    signature BYTEA NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (org_id, device_id, generation)
);

CREATE TABLE revocation_floors (
    org_id TEXT NOT NULL REFERENCES orgs (org_id),
    device_id TEXT NOT NULL,
    through_generation BIGINT NOT NULL CHECK (through_generation >= 0),
    PRIMARY KEY (org_id, device_id)
);

COMMIT;
