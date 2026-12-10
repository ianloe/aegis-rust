ALTER TABLE "AuthChallenge"
    ADD COLUMN IF NOT EXISTS "sessionId" TEXT;
