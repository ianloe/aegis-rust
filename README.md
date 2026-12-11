<p align="center">
  <img src="static/aegis-banner.png" alt="Aegis AI Governance Platform" width="680" />
</p>

# Aegis: AI Governance Platform (Rust)

A full-stack Rust rewrite of [ianloe/aegisx](https://github.com/ianloe/aegisx) — an evidence-based enterprise AI governance and agent appraisal platform operationalising **FRAME** and **AAEF** (by Ian Loe, Tactics Solutions, licensed under Creative Commons BY-NC 4.0).

## Stack

- **Web Framework**: Axum 0.8 + Tokio
- **Database**: PostgreSQL 16 via SQLx (migrations + runtime queries, 100% schema-compatible with `aegisx`)
- **UI**: Askama 0.16 SSR templates + vendored HTMX 2.0 + compiled Tailwind CSS (zero third-party runtime CDNs)
- **Authentication**: `scrypt` password hashing, DB-backed revocable sessions (`__Host-` cookies with `HttpOnly`, `SameSite=Strict`, `Secure`), RFC 6238 TOTP MFA with QR code enrolment, and WebAuthn / FIDO2 Passkeys (`webauthn-rs`)

## Security Architecture & Hardening

Aegis is engineered as a defence-in-depth governance platform with automated regression tests covering every security control:

- **XSS & Browser Hardening**:
  - Strict `Content-Security-Policy` (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'`), `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` on `/api/*`, and conditional `Strict-Transport-Security`.
  - Zero inline scripts and zero `innerHTML` API rendering; all client DOM updates use `createElement`, `textContent`, and `replaceChildren`.
  - CSRF defence in depth via `SameSite=Strict` session cookies plus server-side `Origin` / `Referer` validation against `APP_ORIGIN`.
- **Authentication, MFA & Passkeys**:
  - **TOTP MFA**: Password-verified setup with pending secret isolation (`mfaPendingSecret`), QR code + `otpauth://` provisioning, replay-protected TOTP verification (`lastTotpStep`), rate-limited attempts, and password + TOTP verification required to disable MFA.
  - **WebAuthn Passkeys**: Hardware security keys and platform authenticators (`webauthn-rs`) with single-use, 5-minute server-stored challenges bound to `WEBAUTHN_RP_ID` and `APP_ORIGIN`.
  - **Session Lifecycle**: Server-side `"Session"` table supporting explicit revocation on logout, 30-minute idle timeout, 12-hour absolute lifetime, `sessionVersion` invalidation, and `/api/auth/sessions` management.
  - **Password Policy**: Enforced minimum 12 characters, email local-part exclusion, 10,000-entry common password rejection, placeholder rejection, and `mustChangePassword` enforcement on newly provisioned accounts.
- **Authorisation & Least Privilege**:
  - Role-based and object-level business-unit scoping enforced in SQL and route handlers (`404` on out-of-scope reads, `403` on out-of-scope writes), preventing cross-BU access and restricting runtime gate relaxation to `ADMIN` and `GOVERNANCE_OFFICE`.
  - Least-privilege `TelemetryApiKey` scopes (`telemetry:ingest`, `telemetry:pydantic`, `telemetry:mcp_a2a`, `discovery:ingest`, `gate:read`), explicit `allowedAssetCodes`, per-key rate limits, and source IP tracking.
- **Cryptographic & Audit Integrity**:
  - Fail-closed startup requiring distinct 32+ character `SESSION_SECRET` and `ENCRYPTION_KEY` (AES-256-GCM `enc:v1:` for TOTP secrets, AI API keys, and alert webhooks) plus `reencrypt-secrets` rotation CLI.
  - Transactional SHA-256 hash-chained `"AuditLogEntry"` (`pg_advisory_xact_lock`, `FOR UPDATE` `beforeState` capture, atomic rollback on audit failure) backed by a database-level append-only trigger blocking `UPDATE` and `DELETE`.
- **Outbound SSRF, Evidence & Rate Limiting**:
  - Outbound URL guard blocking private/reserved IPv4 & IPv6 ranges and cloud metadata endpoints, failing closed on DNS errors, and pinning vetted `SocketAddr`s via `resolve_to_addrs` to prevent DNS rebinding.
  - Evidence upload hardening with UUID-only storage paths, `infer` magic-byte allowlist sniffing (`415` on mismatch), streaming SHA-256 digests, `https://` link validation, body size limits, and RFC 6266 `Content-Disposition` downloads.
  - `ConnectInfo<SocketAddr>` and right-to-left `X-Forwarded-For` rate limiting (`TRUSTED_PROXY_HOPS`) with bounded buckets, expired-bucket eviction, and progressive login backoff.
- **Container & Supply Chain Hardening**:
  - Non-root `aegis` container user, `read_only: true` root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, `HEALTHCHECK`, least-privilege `aegis_app` PostgreSQL role script, minimal `sqlx` (`postgres`-only) features, and CI `cargo audit` / `cargo deny` checks (`deny.toml`).

## Quick Start

1. Copy `.env.example` to `.env` and configure `DATABASE_URL`, `SESSION_SECRET`, `ENCRYPTION_KEY`, and `INITIAL_ADMIN_PASSWORD`:
   ```bash
   cp .env.example .env
   ```
2. Run with Cargo (requires PostgreSQL 16):
   ```bash
   cargo run --release
   ```
   Or with Docker Compose:
   ```bash
   docker compose up --build -d
   ```
3. Open `http://localhost:3000` and sign in with `INITIAL_ADMIN_EMAIL` and `INITIAL_ADMIN_PASSWORD`.

## Testing

```bash
TEST_DATABASE_URL="postgresql://aegisx:aegisx@127.0.0.1:5439/aegisx_test" \
AEGIS_REQUIRE_DB_TESTS=true AEGIS_DEV_MODE=true cargo test --no-fail-fast
```

## Production hardening checklist

- **TLS termination**: Terminate TLS at a reverse proxy (Caddy, Nginx, Cloudflare, or ALB) and leave `ALLOW_INSECURE_HTTP=false` so `__Host-aegisx_session` cookies (`Secure`, `HttpOnly`, `SameSite=Strict`) and `Strict-Transport-Security` headers are active. Set `APP_ORIGIN` to the canonical external `https://` origin.
- **Reverse proxy & rate limiting**: When running behind a reverse proxy, set `TRUST_PROXY=true` and `TRUSTED_PROXY_HOPS` to the exact number of trusted proxy hops (default `1`) so `X-Forwarded-For` is parsed from the right. Keep `TRUST_PROXY=false` when directly exposed.
- **Least-privilege DB & secrets**: Never set `AEGIS_DEV_MODE=true` in production. Generate distinct 32+ byte secrets (`openssl rand -hex 32`) for `SESSION_SECRET` and `ENCRYPTION_KEY`, set `AEGIS_APP_DB_USER` / `AEGIS_APP_DB_PASSWORD` for the non-superuser runtime pool (`DATABASE_URL`) and `MIGRATION_DATABASE_URL` for schema migrations, supply a strong `INITIAL_ADMIN_PASSWORD` (12+ characters), and optionally enable `HIBP_RANGE_CHECK=true` for Have I Been Pwned k-anonymity password checks.
- **Maker-checker & step-up auth**: Keep `GovernanceConfig.allowSelfApproval` set to `false` so approvers must differ from requesters; privileged admin actions (passkey management, creating/promoting `ADMIN`/`GOVERNANCE_OFFICE` users, BYO-AI config, alert webhook/Telegram targets, and wildcard/discovery telemetry keys) require step-up password + TOTP verification.
- **Key rotation**: Add the retiring key to `ENCRYPTION_KEY_PREVIOUS` (comma-separated), set the new `ENCRYPTION_KEY`, run `aegis-rust reencrypt-secrets` to re-encrypt all stored TOTP secrets, AI API keys, and webhook URLs, then remove the old key from `ENCRYPTION_KEY_PREVIOUS`.
- **Backups**: Back up both `postgres_data` (PostgreSQL database) and `evidence_uploads` (`UPLOAD_DIR`) on an encrypted, tested schedule.

## Attribution

**FRAME and AAEF by Ian Loe, Tactics Solutions, licensed CC BY-NC 4.0.**
