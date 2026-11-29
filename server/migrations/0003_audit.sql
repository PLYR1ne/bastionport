-- ENKI local control plane, migration 0003.
-- Append-only audit records for identity, enrollment, and lease changes.
-- UPDATE and DELETE are rejected by trigger. Issuance writes a row in the same transaction.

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

COMMIT;
