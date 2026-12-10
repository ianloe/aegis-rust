# Security Remediation Notes

This document summarises the security remediations implemented across the Aegis AI Governance Platform (Rust) codebase, including database migrations, environment variable changes, and dependency audit notes.

## Summary of Changes

- **C1 (Stored XSS & Inline Scripts)**: Replaced `innerHTML` API rendering in `static/js/module.js` with DOM-safe `createElement` / `textContent` / `replaceChildren`. Moved all inline `<script>` and `onclick=` handlers into `static/js/` and passed template parameters via `data-` attributes.
- **C2 (MFA Reset & Disable)**: Added `mfaPendingSecret` (`0002_mfa_pending_secret.sql`), required `currentPassword` for `setup_mfa` (returning `409` if already enabled), rate-limited `verify_mfa` per user, required `currentPassword` + current TOTP code + `sessionVersion` bump + cookie re-issue for `disable_mfa`, rate-limited `change_password` + cookie re-issue, and transactionally audited `MFA_SETUP_STARTED`, `MFA_ENABLED`, `MFA_DISABLED`, and `PASSWORD_CHANGED`.
- **H1 (Fallback Secrets & Default Bind)**: Inverted production detection so production is the default unless `AEGIS_DEV_MODE=true`. Refused startup outside dev mode if `SESSION_SECRET` or `ENCRYPTION_KEY` is missing, `<32` bytes, contains `CHANGE_ME`, or if the two are equal. Removed `session_secret` from `decryption_keys` (use `ENCRYPTION_KEY_PREVIOUS` for rotation), added `aegis-rust reencrypt-secrets`, and changed default `BIND_ADDR` to `127.0.0.1:3000`.
- **H2 (Object-Level Authorisation / BU Scoping)**: Added `load_asset_scope`, `ensure_asset_read` (`404`), `ensure_asset_write` (`403`), and `resolve_evidence_asset_id` in `src/rbac.rs`. Enforced business-unit / owner scoping across asset, risk, incident, action, FRAME, authority, AAEF, stage-gate, vendor, evidence (`0003_evidence_asset_id.sql`), ROI, board-pack PDF, and assurance routes, and restricted relaxing `SUSPENDED`/`RESTRICTED` runtime gates to `ADMIN` and `GOVERNANCE_OFFICE`.
- **H3 (Transactional Audit Coverage & Admin Guards)**: Converted all mutating handlers to execute inside a single PostgreSQL transaction with `append_audit_in_tx` and `FOR UPDATE` `before_state` capture. Added missing audit actions (`USER_*`, `BU_CREATED`, `AI_CONFIG_UPDATED`, `ALERT_RULE_UPDATED`, `TELEMETRY_KEY_*`, `RISK_UPDATED`, `CONTROL_UPDATED`, `INCIDENT_UPDATED`, `ACTION_UPDATED`, `MAPPING_*`, `EVIDENCE_DELETED`, `ASSURANCE_*`, `ROI_*`, `DISCOVERY_UPDATED`, `LOGIN_FAILED`, `LOGOUT`), prevented admin self-demotion/deactivation and zero-admin state, and mapped duplicate user emails to `409`.
- **H4 (Telemetry Key Least Privilege)**: Added `scopes TEXT[]` and `lastUsedIp` (`0004_telemetry_key_scopes.sql`), required non-empty `allowedAssetCodes` (`*` requires `allowAllAssets: true`), enforced per-endpoint scopes (`telemetry:ingest`, `telemetry:pydantic`, `telemetry:mcp_a2a`, `discovery:ingest`, `gate:read`), added per-key rate limiting (600 req/min), capped discovery batches at 500 events, and validated discovery hostname/field lengths.
- **M1 (Security Headers, Vendored Assets & CSRF Origin Check)**: Vendored `htmx.min.js` and compiled Tailwind CSS into `static/css/app.css` (removed CDN script tags). Added `Content-Security-Policy` (without `'unsafe-inline'`), `Permissions-Policy`, `Cross-Origin-Opener-Policy`, conditional `Strict-Transport-Security`, `Cache-Control: no-store` on `/api/*`, `SameSite=Strict` cookies, and `Origin`/`Referer` verification against `APP_ORIGIN` for cookie-authenticated non-GET/HEAD requests.
- **M2 (Session Revocation & Idle Timeout)**: Added the `"Session"` table (`0005_session_table.sql`) with 30-minute idle timeout and 12-hour absolute expiry, revoked sessions on `logout`, added `GET`/`DELETE /api/auth/sessions`, and used `__Host-aegisx_session` when `Secure` is enabled.
- **M3 (Rate Limiting)**: Enabled `ConnectInfo<SocketAddr>` IP extraction when `TRUST_PROXY=false`, right-to-left `X-Forwarded-For` parsing via `TRUSTED_PROXY_HOPS` when `TRUST_PROXY=true`, periodic expired bucket eviction + max bucket cap, progressive per-email backoff + brute-force alert, and per-user rate limiting on `POST /api/auth/security`.
- **M4 (SSRF & DNS Rebinding)**: Expanded reserved IPv4/IPv6 checks (`192.0.0.0/24`, `198.18.0.0/15`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `64:ff9b::/96`, `2002::/16`, `::/96`), failed closed on DNS lookup errors, pinned resolved `SocketAddr`s via `reqwest::ClientBuilder::resolve_to_addrs`, removed upstream AI error relaying, and validated Custom OpenAI base URLs at save time.
- **M5 (Evidence Upload/Download Hardening)**: Added `sha256` and `deletedAt` (`0006_evidence_hardening.sql`), UUID-only on-disk filenames, streaming multipart writes, `infer` magic-byte allowlist sniffing (`415` on mismatch), 25 MB evidence / 1 MB global body limits, soft-delete + file unlink, `https://` link validation, and RFC 6266 `Content-Disposition` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- **M6 (AI Insights Proxy Hardening)**: Removed free-text `prompt` (`deny_unknown_fields`), restricted `scope` to `EXECUTIVE` / `RISK` / `PORTFOLIO`, added per-user (10/hr) and per-org (200/day) rate limits, and audited `AI_INSIGHT_GENERATED`.
- **M7 (Stub Endpoints)**: Returned `501 Not Implemented` from `/api/auth/passkey/*` and `/api/auth/sso*` and removed passkey UI advertisement.
- **M8 (Password Policy)**: Added `src/auth/password_policy.rs` (12–256 chars, no `CHANGE_ME`, no email local part, 10k common-password check) across `create_user`, `change_password`, and initial admin seeding, plus `mustChangePassword` (`0007_must_change_password.sql`) restricting API access until password change.
- **L1 (Container & Database Hardening)**: Configured non-root `aegis` user and `HEALTHCHECK` in `Dockerfile`, `read_only`, `cap_drop: [ALL]`, and `no-new-privileges:true` in `docker-compose.yml`, least-privilege `aegis_app` DB init script (`docker/postgres-init/01-app-role.sql`), and append-only trigger on `"AuditLogEntry"` (`0008_audit_append_only_trigger.sql`).
- **L2 (Dependencies)**: Disabled `sqlx` default features (`postgres` only) and upgraded `askama` to `0.16` with `default-features = false`, removing `libsqlite3-sys`, `rsa`, and `basic-toml` from the compiled dependency graph (`cargo tree`). Added `deny.toml` and `.github/workflows/ci.yml`.
- **L3 (Asset Enumeration)**: Authenticated callers before looking up assets in `GET /api/assets/{id}/gate`, returning `404` for both not-found and out-of-scope.
- **L4 (Information Leakage)**: Masked secret prefixes (`****abcd`), disabled redirects and redacted URLs in Telegram error logs, and removed asset-code echoing from telemetry scope errors.
- **L5 (Secure Defaults)**: Required `DATABASE_URL` outside `AEGIS_DEV_MODE=true`, updated `.env.example` to `127.0.0.1:3000` with `openssl rand -hex 32` instructions, and added the Production hardening checklist to `README.md`.

## Migrations

All migrations in `migrations/` run automatically at application startup via `sqlx::migrate!`:

1. `0002_mfa_pending_secret.sql` — adds `"User"."mfaPendingSecret"`
2. `0003_evidence_asset_id.sql` — adds `"Evidence"."assetId"` and backfills `"AI_ASSET"` links
3. `0004_telemetry_key_scopes.sql` — adds `"TelemetryApiKey"."scopes"` and `"lastUsedIp"`
4. `0005_session_table.sql` — creates `"Session"` table for revocable sessions and idle timeouts
5. `0006_evidence_hardening.sql` — adds `"Evidence"."sha256"` and `"deletedAt"`
6. `0007_must_change_password.sql` — adds `"User"."mustChangePassword"`
7. `0008_audit_append_only_trigger.sql` — enforces append-only `"AuditLogEntry"` at the database level

## Environment Variables

- `AEGIS_DEV_MODE`: Set to `true` only for local development; defaults to production (`false`).
- `DATABASE_URL`: Required outside `AEGIS_DEV_MODE=true` (no default credentials).
- `SESSION_SECRET` & `ENCRYPTION_KEY`: Required outside `AEGIS_DEV_MODE=true`, minimum 32 characters, distinct, and must not contain `CHANGE_ME`.
- `ENCRYPTION_KEY_PREVIOUS`: Optional comma-separated retiring keys used during key rotation with `aegis-rust reencrypt-secrets`.
- `BIND_ADDR`: Defaults to `127.0.0.1:3000`.
- `TRUST_PROXY` & `TRUSTED_PROXY_HOPS`: Configure `TRUST_PROXY=true` and exact hop count (default `1`) only behind a trusted reverse proxy.
- `ALLOW_PRIVATE_OUTBOUND`: Replaces `ALLOW_LOCAL_WEBHOOKS` (still accepted as fallback) for both webhooks and Custom OpenAI base URLs; defaults to `false`.
- `INITIAL_ADMIN_PASSWORD`: Must satisfy the 12-character password policy and must not contain `CHANGE_ME`.

## Dependency Audit Follow-Ups

- `chrono` (`RUSTSEC-2026-0543`, unmaintained): Explicitly allowed in `deny.toml` for now; migrate remaining `chrono` date/time usage to `time` (already in the dependency tree) as a follow-up.
- `sqlx` optional feature resolution keeps `libsqlite3-sys` and `rsa` entries in `Cargo.lock` even when disabled via `default-features = false`, though neither crate is in the compiled dependency graph (`cargo tree -i libsqlite3-sys` and `cargo tree -i rsa` are empty, and both are banned in `deny.toml`).
- `cargo-deny` was not installed in this local environment; `.github/workflows/ci.yml` runs `cargo deny check advisories bans` in CI.
