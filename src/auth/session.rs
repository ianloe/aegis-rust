use axum_extra::extract::cookie::{Cookie, SameSite};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::PgPool;
use subtle::ConstantTimeEq;

use crate::{
    config::AppConfig,
    error::{AppError, AppResult},
    models::RoleCode,
    rbac::{Permission, has_permission},
};

pub const SESSION_COOKIE_NAME: &str = "aegisx_session";
pub const SESSION_MAX_AGE_SECONDS: i64 = 60 * 60 * 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionUser {
    pub id: String,
    pub email: String,
    pub name: String,
    pub role: RoleCode,
    pub business_unit_id: Option<String>,
    pub session_version: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionPayload {
    pub id: String,
    pub email: String,
    pub name: String,
    pub role: RoleCode,
    pub business_unit_id: Option<String>,
    pub session_version: i32,
    pub exp: i64,
}

fn sign_data(secret: &str, data: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(data.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

pub fn encode_session(cfg: &AppConfig, user: &SessionUser) -> String {
    let payload = SessionPayload {
        id: user.id.clone(),
        email: user.email.clone(),
        name: user.name.clone(),
        role: user.role,
        business_unit_id: user.business_unit_id.clone(),
        session_version: user.session_version,
        exp: chrono::Utc::now().timestamp() + SESSION_MAX_AGE_SECONDS,
    };
    let json_bytes = serde_json::to_vec(&payload).expect("session serialization");
    let body = URL_SAFE_NO_PAD.encode(json_bytes);
    let sig = sign_data(&cfg.session_secret, &body);
    format!("{body}.{sig}")
}

pub fn decode_session(cfg: &AppConfig, token: Option<&str>) -> Option<SessionPayload> {
    let token = token?;
    let (body, sig) = token.split_once('.')?;
    if body.is_empty() || sig.is_empty() {
        return None;
    }

    let expected_sig = sign_data(&cfg.session_secret, body);
    if sig.len() != expected_sig.len()
        || !bool::from(sig.as_bytes().ct_eq(expected_sig.as_bytes()))
    {
        return None;
    }

    let decoded_bytes = URL_SAFE_NO_PAD.decode(body).ok()?;
    let payload: SessionPayload = serde_json::from_slice(&decoded_bytes).ok()?;
    if payload.exp < chrono::Utc::now().timestamp() || payload.id.is_empty() {
        return None;
    }
    Some(payload)
}

pub fn build_session_cookie(cfg: &AppConfig, user: &SessionUser) -> Cookie<'static> {
    let token = encode_session(cfg, user);
    Cookie::build((SESSION_COOKIE_NAME, token))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(cfg.is_production && !cfg.allow_insecure_http)
        .path("/")
        .max_age(time::Duration::seconds(SESSION_MAX_AGE_SECONDS))
        .build()
}

pub fn build_clear_session_cookie() -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, ""))
        .http_only(true)
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(time::Duration::ZERO)
        .build()
}

pub async fn resolve_session_from_token(
    pool: &PgPool,
    cfg: &AppConfig,
    token: Option<&str>,
) -> Option<SessionUser> {
    let decoded = decode_session(cfg, token)?;

    let row = sqlx::query_as::<_, (bool, String, String, Option<String>, i32, String)>(
        r#"
        SELECT u."isActive", u.email, u.name, u."businessUnitId", u."sessionVersion", r.code::text
        FROM "User" u
        JOIN "Role" r ON r.id = u."roleId"
        WHERE u.id = $1
        "#,
    )
    .bind(&decoded.id)
    .fetch_optional(pool)
    .await
    .ok()??;

    let (is_active, email, name, business_unit_id, session_version, role_str) = row;
    if !is_active || session_version != decoded.session_version {
        return None;
    }

    let role = RoleCode::from_str_opt(&role_str)?;
    Some(SessionUser {
        id: decoded.id,
        email,
        name,
        role,
        business_unit_id,
        session_version,
    })
}

pub async fn require_api_session(
    pool: &PgPool,
    cfg: &AppConfig,
    token: Option<&str>,
    required_permission: Option<Permission>,
) -> AppResult<SessionUser> {
    let session = resolve_session_from_token(pool, cfg, token)
        .await
        .ok_or_else(|| AppError::Unauthorized("Authentication required.".to_string()))?;

    if let Some(perm) = required_permission {
        if !has_permission(session.role, perm) {
            return Err(AppError::Forbidden(
                "Insufficient permissions for this action.".to_string(),
            ));
        }
    }

    Ok(session)
}
