use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::net::SocketAddr;

use crate::{
    auth::{rate_limit::resolve_client_ip, session::resolve_session_from_token},
    config::AppConfig,
    error::{AppError, AppResult},
    models::RoleCode,
    rbac::{Permission, has_permission},
};

pub const ALL_TELEMETRY_SCOPES: &[&str] = &[
    "telemetry:ingest",
    "telemetry:pydantic",
    "telemetry:mcp_a2a",
    "discovery:ingest",
    "gate:read",
];

pub const DEFAULT_TELEMETRY_SCOPES: &[&str] = &["telemetry:ingest", "gate:read"];

pub fn hash_telemetry_token(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn is_asset_allowed_for_key(allowed_asset_codes: &[String], asset_code: &str) -> bool {
    if allowed_asset_codes.is_empty() {
        return false;
    }
    if allowed_asset_codes.iter().any(|c| c == "*") {
        return true;
    }
    allowed_asset_codes.iter().any(|c| c == asset_code)
}

#[derive(Debug, Clone)]
pub struct TelemetryAuthResult {
    pub actor_id: String,
    pub actor_email: String,
    pub key_id: Option<String>,
    pub allowed_asset_codes: Vec<String>,
    pub max_benefit_amount: Option<f64>,
    pub session_role: Option<RoleCode>,
    pub session_business_unit_id: Option<String>,
}

pub async fn authenticate_telemetry_or_session(
    pool: &PgPool,
    cfg: &AppConfig,
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    session_token: Option<&str>,
    session_permission: Permission,
    asset_code: Option<&str>,
    required_scope: &str,
) -> AppResult<TelemetryAuthResult> {
    if let Some(auth_val) = headers.get("authorization").and_then(|v| v.to_str().ok())
        && let Some(raw_token) = auth_val.strip_prefix("Bearer ")
    {
        let raw_token = raw_token.trim();
        if raw_token.is_empty() {
            return Err(AppError::Unauthorized("Empty Bearer token.".to_string()));
        }
        let key_hash = hash_telemetry_token(raw_token);

        let row = sqlx::query_as::<
            _,
            (
                String,
                String,
                bool,
                Vec<String>,
                Vec<String>,
                Option<DateTime<Utc>>,
                Option<f64>,
                String,
            ),
        >(
            r#"
                SELECT k.id, k."keyPrefix", k."isActive", k."allowedAssetCodes", k."scopes",
                       k."expiresAt", k."maxBenefitAmount", u.id
                FROM "TelemetryApiKey" k
                JOIN "User" u ON u.id = k."createdById"
                WHERE k."keyHash" = $1 AND u."isActive" = true
                "#,
        )
        .bind(&key_hash)
        .fetch_optional(pool)
        .await?;

        let Some((
            key_id,
            key_prefix,
            is_active,
            allowed_asset_codes,
            scopes,
            expires_at,
            max_benefit_amount,
            created_by_id,
        )) = row
        else {
            return Err(AppError::Unauthorized(
                "Invalid, expired, or revoked telemetry API key.".to_string(),
            ));
        };

        if !is_active || expires_at.map(|e| e < Utc::now()).unwrap_or(false) {
            return Err(AppError::Unauthorized(
                "Invalid, expired, or revoked telemetry API key.".to_string(),
            ));
        }

        if !scopes.iter().any(|s| s == required_scope) {
            return Err(AppError::Forbidden(format!(
                "Telemetry API key lacks required scope \"{required_scope}\"."
            )));
        }

        if let Some(code) = asset_code
            && !is_asset_allowed_for_key(&allowed_asset_codes, code)
        {
            return Err(AppError::Forbidden(
                "Telemetry API key is not scoped for this asset.".to_string(),
            ));
        }

        let source_ip = resolve_client_ip(headers, peer_addr, cfg);
        let _ = sqlx::query(
            r#"UPDATE "TelemetryApiKey" SET "lastUsedAt" = NOW(), "lastUsedIp" = COALESCE($1, "lastUsedIp") WHERE id = $2"#,
        )
        .bind(source_ip)
        .bind(&key_id)
        .execute(pool)
        .await;

        return Ok(TelemetryAuthResult {
            actor_id: created_by_id,
            actor_email: format!("telemetry:{key_prefix}"),
            key_id: Some(key_id),
            allowed_asset_codes,
            max_benefit_amount,
            session_role: None,
            session_business_unit_id: None,
        });
    }

    let session = resolve_session_from_token(pool, cfg, session_token)
        .await
        .ok_or_else(|| {
            AppError::Unauthorized(
                "Valid Bearer telemetry API key or authorized session required.".to_string(),
            )
        })?;

    if !has_permission(session.role, session_permission) {
        return Err(AppError::Unauthorized(
            "Valid Bearer telemetry API key or authorized session required.".to_string(),
        ));
    }

    Ok(TelemetryAuthResult {
        actor_id: session.id,
        actor_email: session.email,
        key_id: None,
        allowed_asset_codes: vec!["*".to_string()],
        max_benefit_amount: None,
        session_role: Some(session.role),
        session_business_unit_id: session.business_unit_id,
    })
}
