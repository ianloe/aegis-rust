# Aegis: AI Governance Platform (Rust)

A full-stack Rust rewrite of [ianloe/aegisx](https://github.com/ianloe/aegisx) — an evidence-based enterprise AI governance and agent appraisal platform operationalising **FRAME** and **AAEF** (by Ian Loe, Tactics Solutions, licensed under Creative Commons BY-NC 4.0).

## Stack

- **Web Framework**: Axum 0.8 + Tokio
- **Database**: PostgreSQL 16 via SQLx (migrations + runtime queries, 100% schema-compatible with `aegisx`)
- **UI**: Askama SSR templates + HTMX 2.0 + Tailwind CSS
- **Security**: `scrypt` password hashing, HMAC-SHA256 HTTP-only sessions, AES-256-GCM secret encryption (`enc:v1:`), RFC 6238 TOTP MFA, SSRF outbound URL guard, SHA-256 hash-chained audit log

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
cargo test
```

## Production hardening checklist

- **TLS termination**: Terminate TLS at a reverse proxy (Caddy, Nginx, Cloudflare, or ALB) and leave `ALLOW_INSECURE_HTTP=false` so `__Host-aegisx_session` cookies (`Secure`, `HttpOnly`, `SameSite=Strict`) and `Strict-Transport-Security` headers are active. Set `APP_ORIGIN` to the canonical external `https://` origin.
- **Reverse proxy & rate limiting**: When running behind a reverse proxy, set `TRUST_PROXY=true` and `TRUSTED_PROXY_HOPS` to the exact number of trusted proxy hops (default `1`) so `X-Forwarded-For` is parsed from the right. Keep `TRUST_PROXY=false` when directly exposed.
- **Secrets & credentials**: Never set `AEGIS_DEV_MODE=true` in production. Generate distinct 32+ byte secrets (`openssl rand -hex 32`) for `SESSION_SECRET` and `ENCRYPTION_KEY`, configure a strong `DATABASE_URL` (preferring the least-privilege `aegis_app` role at runtime), and supply a strong `INITIAL_ADMIN_PASSWORD` (12+ characters).
- **Key rotation**: Add the retiring key to `ENCRYPTION_KEY_PREVIOUS` (comma-separated), set the new `ENCRYPTION_KEY`, run `aegis-rust reencrypt-secrets` to re-encrypt all stored TOTP secrets, AI API keys, and webhook URLs, then remove the old key from `ENCRYPTION_KEY_PREVIOUS`.
- **Backups**: Back up both `postgres_data` (PostgreSQL database) and `evidence_uploads` (`UPLOAD_DIR`) on an encrypted, tested schedule.

## Attribution

**FRAME and AAEF by Ian Loe, Tactics Solutions, licensed CC BY-NC 4.0.**
