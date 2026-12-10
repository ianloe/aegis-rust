ALTER TABLE "Evidence" ADD COLUMN IF NOT EXISTS "assetId" TEXT REFERENCES "AIAsset"("id") ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS "Evidence_assetId_idx" ON "Evidence"("assetId");
UPDATE "Evidence" e
SET "assetId" = a."id"
FROM "AIAsset" a
WHERE e."assetId" IS NULL AND e."entityType" = 'AI_ASSET' AND e."entityId" = a."id";
