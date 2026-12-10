ALTER TABLE "TelemetryApiKey"
    ADD COLUMN IF NOT EXISTS "scopes" TEXT[] NOT NULL DEFAULT ARRAY['telemetry:ingest', 'telemetry:pydantic', 'telemetry:mcp_a2a', 'gate:read']::TEXT[],
    ADD COLUMN IF NOT EXISTS "lastUsedIp" TEXT;

ALTER TABLE "TelemetryApiKey"
    ALTER COLUMN "scopes" SET DEFAULT ARRAY['telemetry:ingest', 'gate:read']::TEXT[];
