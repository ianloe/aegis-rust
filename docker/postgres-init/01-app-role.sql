-- Least-privilege application role for runtime connections (run migrations as owner).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_app') THEN
        CREATE ROLE aegis_app LOGIN PASSWORD 'CHANGE_ME_APP_DB_PASSWORD';
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO aegis_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO aegis_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO aegis_app;
-- Note: after initial migration, restrict AuditLogEntry to append-only:
-- REVOKE UPDATE, DELETE ON "AuditLogEntry" FROM aegis_app;
