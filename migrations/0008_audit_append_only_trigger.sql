CREATE OR REPLACE FUNCTION aegis_audit_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'AuditLogEntry is append-only and cannot be %', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_log_append_only ON "AuditLogEntry";
CREATE TRIGGER audit_log_append_only
    BEFORE UPDATE OR DELETE ON "AuditLogEntry"
    FOR EACH ROW EXECUTE FUNCTION aegis_audit_append_only();
