ALTER TABLE "WebAuthnCredential"
    ADD COLUMN IF NOT EXISTS "passkeyJson" JSONB;

ALTER TABLE "AuthChallenge"
    ADD COLUMN IF NOT EXISTS "stateJson" JSONB;
