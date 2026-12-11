REVOKE CREATE ON SCHEMA public FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_app') THEN
        REVOKE CREATE ON SCHEMA public FROM aegis_app;
        GRANT USAGE ON SCHEMA public TO aegis_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO aegis_app;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO aegis_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON "AuditLogEntry" FROM aegis_app;
        GRANT SELECT, INSERT ON "AuditLogEntry" TO aegis_app;
    END IF;
END
$$;
