-- ENKI local control plane, migration 0003.
-- Append-only audit records for identity, enrollment, and lease changes.
-- UPDATE, DELETE, and TRUNCATE are rejected by trigger.
-- The application role must not be granted UPDATE, DELETE, or TRUNCATE.
-- Issuance writes a row in the same transaction.

BEGIN;

CREATE TABLE audit_records (
    audit_id BIGSERIAL PRIMARY KEY,
    recorded_at BIGINT NOT NULL,
    org_id TEXT,
    kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    detail TEXT NOT NULL
);

CREATE FUNCTION enki_reject_audit_mutation() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_records is append-only';
END;
$$;

CREATE TRIGGER enki_audit_records_append_only
    BEFORE UPDATE OR DELETE ON audit_records
    FOR EACH ROW
    EXECUTE PROCEDURE enki_reject_audit_mutation();

CREATE TRIGGER enki_audit_records_no_truncate
    BEFORE TRUNCATE ON audit_records
    FOR EACH STATEMENT
    EXECUTE PROCEDURE enki_reject_audit_mutation();

REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_records FROM PUBLIC;

COMMENT ON TABLE audit_records IS
    'append-only; the application role must not be granted UPDATE, DELETE, or TRUNCATE';

COMMIT;
