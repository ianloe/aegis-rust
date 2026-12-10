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

## Attribution

**FRAME and AAEF by Ian Loe, Tactics Solutions, licensed CC BY-NC 4.0.**
