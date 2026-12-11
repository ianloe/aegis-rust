use axum::{
    Json,
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};
use chrono::{Duration, Utc};
use rand::RngCore;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

use crate::{
    audit::{AuditInput, append_audit_in_tx, write_audit_log},
    auth::{
        mfa::{build_otpauth_uri, generate_totp_secret, verify_totp_code_with_step},
        passkey::{build_webauthn, user_unique_id},
        password::{hash_password, verify_password},
        password_policy::{check_hibp_range_if_enabled, validate_new_password},
        rate_limit::resolve_client_ip,
        session::{
            SESSION_MAX_AGE_SECONDS, SessionUser, build_clear_session_cookie_for,
            create_session_cookie, encode_session_with_sid, extract_session_token,
            require_api_session, resolve_session_from_token, revoke_session_by_token,
            session_cookie_name,
        },
        step_up::{StepUpBody, require_step_up},
    },
    error::{AppError, AppResult},
    governance::alerts::{DispatchAlertInput, dispatch_alert},
    models::RoleCode,
    security::secret_crypto::{decrypt_secret, encrypt_secret},
    state::AppState,
};

#[derive(Deserialize)]
#[serde(untagged)]
pub enum LoginRequest {
    MfaChallenge {
        #[serde(rename = "challengeToken")]
        challenge_token: String,
        #[serde(rename = "mfaCode")]
        mfa_code: String,
    },
    Credentials {
        email: String,
        password: String,
        #[serde(rename = "mfaCode")]
        mfa_code: Option<String>,
    },
}

pub async fn login(
    State(state): State<AppState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> AppResult<Response> {
    let ip = resolve_client_ip(&headers, peer.map(|c| c.0.0), &state.config);
    if let Some(ref ip_addr) = ip {
        let rate = state
            .rate_limiter
            .check(&format!("login:{ip_addr}"), 10, 5 * 60 * 1000);
        if !rate.allowed {
            return Err(AppError::RateLimited {
                message: format!(
                    "Too many sign-in attempts. Try again in {}s.",
                    rate.retry_after_seconds
                ),
                retry_after_seconds: rate.retry_after_seconds,
            });
        }
    }

    match payload {
        LoginRequest::MfaChallenge {
            challenge_token,
            mfa_code,
        } => {
            let mfa_rate =
                state
                    .rate_limiter
                    .check(&format!("mfa:{challenge_token}"), 5, 5 * 60 * 1000);
            if !mfa_rate.allowed {
                let _ = sqlx::query(
                    r#"DELETE FROM "AuthChallenge" WHERE challenge = $1 AND type = 'MFA_PENDING'"#,
                )
                .bind(&challenge_token)
                .execute(&state.pool)
                .await;
                return Err(AppError::RateLimited {
                    message: "Too many invalid MFA attempts. Please sign in again.".to_string(),
                    retry_after_seconds: mfa_rate.retry_after_seconds,
                });
            }

            let challenge_row: Option<(String, Option<String>, String, chrono::DateTime<Utc>)> =
                sqlx::query_as(
                    r#"SELECT id, "userId", type, "expiresAt" FROM "AuthChallenge" WHERE challenge = $1"#,
                )
                .bind(&challenge_token)
                .fetch_optional(&state.pool)
                .await?;

            let Some((ch_id, Some(user_id), ch_type, expires_at)) = challenge_row else {
                return Err(AppError::Unauthorized(
                    "MFA session expired. Please sign in again.".to_string(),
                ));
            };
            if ch_type != "MFA_PENDING" || expires_at < Utc::now() {
                return Err(AppError::Unauthorized(
                    "MFA session expired. Please sign in again.".to_string(),
                ));
            }

            let user_row: Option<(
                String,
                String,
                String,
                bool,
                Option<String>,
                i32,
                bool,
                Option<String>,
                Option<i32>,
                String,
            )> = sqlx::query_as(
                r#"
                SELECT u.id, u.email, u.name, u."isActive", u."businessUnitId", u."sessionVersion",
                       u."mfaEnabled", u."mfaSecret", u."lastTotpStep", r.code::text
                FROM "User" u
                JOIN "Role" r ON r.id = u."roleId"
                WHERE u.id = $1
                "#,
            )
            .bind(&user_id)
            .fetch_optional(&state.pool)
            .await?;

            let Some((
                id,
                email,
                name,
                is_active,
                bu_id,
                sess_ver,
                mfa_enabled,
                mfa_secret,
                last_totp_step,
                role_str,
            )) = user_row
            else {
                return Err(AppError::Unauthorized(
                    "MFA is not active for this account.".to_string(),
                ));
            };

            if !is_active || !mfa_enabled || mfa_secret.is_none() {
                return Err(AppError::Unauthorized(
                    "MFA is not active for this account.".to_string(),
                ));
            }

            let totp_rate = state
                .rate_limiter
                .check(&format!("totp-user:{id}"), 5, 5 * 60 * 1000);
            if !totp_rate.allowed {
                return Err(AppError::RateLimited {
                    message: format!(
                        "Too many MFA attempts. Try again in {}s.",
                        totp_rate.retry_after_seconds
                    ),
                    retry_after_seconds: totp_rate.retry_after_seconds,
                });
            }

            let secret = decrypt_secret(&state.config, mfa_secret.as_deref());
            let totp_check = verify_totp_code_with_step(
                &secret,
                &mfa_code,
                1,
                Utc::now().timestamp_millis(),
                last_totp_step.map(i64::from),
            );
            let Some(step) = totp_check.step.filter(|_| totp_check.valid) else {
                return Err(AppError::Unauthorized(
                    "Invalid or already-used 6-digit authenticator code.".to_string(),
                ));
            };

            sqlx::query(r#"DELETE FROM "AuthChallenge" WHERE id = $1"#)
                .bind(&ch_id)
                .execute(&state.pool)
                .await?;
            sqlx::query(
                r#"UPDATE "User" SET "lastTotpStep" = $1, "updatedAt" = NOW() WHERE id = $2"#,
            )
            .bind(step as i32)
            .bind(&id)
            .execute(&state.pool)
            .await?;

            let role = RoleCode::from_str_opt(&role_str).unwrap_or(RoleCode::Executive);
            let session_user = SessionUser {
                id: id.clone(),
                email: email.clone(),
                name,
                role,
                business_unit_id: bu_id,
                session_version: sess_ver,
                must_change_password: false,
                sid: String::new(),
            };

            let ua = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok());
            let cookie =
                create_session_cookie(&state.pool, &state.config, &session_user, ua, ip.as_deref())
                    .await?;
            write_audit_log(
                &state.pool,
                AuditInput {
                    actor_id: Some(id.clone()),
                    actor_email: email,
                    action: "LOGIN_MFA".to_string(),
                    entity_type: "USER".to_string(),
                    entity_id: id,
                    before_state: None,
                    after_state: Some(json!({ "role": role })),
                },
            )
            .await?;

            Ok((jar.add(cookie), Json(json!({ "user": session_user }))).into_response())
        }
        LoginRequest::Credentials {
            email,
            password,
            mfa_code,
        } => {
            let normalized_email = email.trim().to_lowercase();
            if let Some(ref ip_addr) = ip {
                let peek = state
                    .rate_limiter
                    .peek(&format!("login-fail:{normalized_email}:{ip_addr}"), 10);
                if !peek.allowed {
                    return Err(AppError::RateLimited {
                        message: format!(
                            "Too many failed sign-in attempts for this account from your address. Try again in {}s.",
                            peek.retry_after_seconds
                        ),
                        retry_after_seconds: peek.retry_after_seconds,
                    });
                }
            }

            let user_row: Option<(
                String,
                String,
                String,
                String,
                bool,
                Option<String>,
                i32,
                bool,
                Option<String>,
                Option<i32>,
                String,
            )> = sqlx::query_as(
                r#"
                SELECT u.id, u.email, u.name, u."passwordHash", u."isActive",
                       u."businessUnitId", u."sessionVersion", u."mfaEnabled",
                       u."mfaSecret", u."lastTotpStep", r.code::text
                FROM "User" u
                JOIN "Role" r ON r.id = u."roleId"
                WHERE LOWER(u.email) = $1
                "#,
            )
            .bind(&normalized_email)
            .fetch_optional(&state.pool)
            .await?;

            let user_exists = user_row.is_some();
            let valid_user = user_row.filter(|row| row.4 && verify_password(&password, &row.3));

            let Some((
                id,
                db_email,
                name,
                _pw_hash,
                _is_active,
                bu_id,
                sess_ver,
                mfa_enabled,
                mfa_secret,
                last_totp_step,
                role_str,
            )) = valid_user
            else {
                tracing::warn!(email = %normalized_email, "Failed login attempt");
                write_audit_log(
                    &state.pool,
                    AuditInput {
                        actor_id: None,
                        actor_email: normalized_email.clone(),
                        action: "LOGIN_FAILED".to_string(),
                        entity_type: "USER".to_string(),
                        entity_id: normalized_email.clone(),
                        before_state: None,
                        after_state: None,
                    },
                )
                .await?;
                if user_exists {
                    if let Some(ref ip_addr) = ip {
                        let ip_email_rate = state.rate_limiter.check(
                            &format!("login-fail:{normalized_email}:{ip_addr}"),
                            10,
                            15 * 60 * 1000,
                        );
                        if !ip_email_rate.allowed {
                            return Err(AppError::RateLimited {
                                message: format!(
                                    "Too many failed sign-in attempts for this account from your address. Try again in {}s.",
                                    ip_email_rate.retry_after_seconds
                                ),
                                retry_after_seconds: ip_email_rate.retry_after_seconds,
                            });
                        }
                    }
                    let email_failures = state.rate_limiter.record_hit(
                        &format!("login-fail-delay:{normalized_email}"),
                        15 * 60 * 1000,
                    );
                    if email_failures == 10 {
                        let _ = dispatch_alert(
                            &state.pool,
                            &state.config,
                            DispatchAlertInput {
                                event_type: "ACCOUNT_BRUTE_FORCE".to_string(),
                                title: format!("Repeated failed sign-ins for {normalized_email}"),
                                message: format!(
                                    "Account {normalized_email} has experienced 10 failed sign-in attempts in 15 minutes."
                                ),
                                severity: "HIGH".to_string(),
                                entity_type: Some("USER".to_string()),
                                entity_id: Some(normalized_email.clone()),
                            },
                        )
                        .await;
                    }
                    // Progressive exponential delay capped at 30s (300ms * 2^(failures-1)).
                    let delay_ms = (300u64
                        .saturating_mul(1u64 << email_failures.saturating_sub(1).min(7)))
                    .min(30_000);
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                } else {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                }
                return Err(AppError::Unauthorized(
                    "Invalid email or password.".to_string(),
                ));
            };

            if mfa_enabled && mfa_secret.is_some() {
                if let Some(code) = mfa_code.filter(|s| !s.trim().is_empty()) {
                    let totp_rate =
                        state
                            .rate_limiter
                            .check(&format!("totp-user:{id}"), 5, 5 * 60 * 1000);
                    if !totp_rate.allowed {
                        return Err(AppError::RateLimited {
                            message: format!(
                                "Too many MFA attempts. Try again in {}s.",
                                totp_rate.retry_after_seconds
                            ),
                            retry_after_seconds: totp_rate.retry_after_seconds,
                        });
                    }
                    let secret = decrypt_secret(&state.config, mfa_secret.as_deref());
                    let totp_check = verify_totp_code_with_step(
                        &secret,
                        &code,
                        1,
                        Utc::now().timestamp_millis(),
                        last_totp_step.map(i64::from),
                    );
                    let Some(step) = totp_check.step.filter(|_| totp_check.valid) else {
                        return Err(AppError::Unauthorized(
                            "Invalid or already-used 6-digit authenticator code.".to_string(),
                        ));
                    };
                    sqlx::query(
                        r#"UPDATE "User" SET "lastTotpStep" = $1, "updatedAt" = NOW() WHERE id = $2"#,
                    )
                    .bind(step as i32)
                    .bind(&id)
                    .execute(&state.pool)
                    .await?;
                } else {
                    let mut token_bytes = [0u8; 24];
                    rand::thread_rng().fill_bytes(&mut token_bytes);
                    let challenge_token = hex::encode(token_bytes);
                    sqlx::query(
                        r#"
                        INSERT INTO "AuthChallenge" (id, challenge, "userId", type, "expiresAt", "createdAt")
                        VALUES ($1, $2, $3, 'MFA_PENDING', $4, NOW())
                        "#,
                    )
                    .bind(uuid::Uuid::new_v4().to_string())
                    .bind(&challenge_token)
                    .bind(&id)
                    .bind(Utc::now() + Duration::minutes(5))
                    .execute(&state.pool)
                    .await?;

                    return Ok(Json(json!({
                        "mfaRequired": true,
                        "challengeToken": challenge_token
                    }))
                    .into_response());
                }
            }

            let role = RoleCode::from_str_opt(&role_str).unwrap_or(RoleCode::Executive);
            let session_user = SessionUser {
                id: id.clone(),
                email: db_email.clone(),
                name,
                role,
                business_unit_id: bu_id,
                session_version: sess_ver,
                must_change_password: false,
                sid: String::new(),
            };

            let ua = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok());
            let cookie =
                create_session_cookie(&state.pool, &state.config, &session_user, ua, ip.as_deref())
                    .await?;
            write_audit_log(
                &state.pool,
                AuditInput {
                    actor_id: Some(id.clone()),
                    actor_email: db_email,
                    action: if mfa_enabled { "LOGIN_MFA" } else { "LOGIN" }.to_string(),
                    entity_type: "USER".to_string(),
                    entity_id: id,
                    before_state: None,
                    after_state: Some(json!({ "role": role })),
                },
            )
            .await?;

            Ok((jar.add(cookie), Json(json!({ "user": session_user }))).into_response())
        }
    }
}

pub async fn logout(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = extract_session_token(&jar);
    if let Some(session) = resolve_session_from_token(&state.pool, &state.config, token).await {
        revoke_session_by_token(&state.pool, &state.config, token).await;
        write_audit_log(
            &state.pool,
            AuditInput {
                actor_id: Some(session.id.clone()),
                actor_email: session.email,
                action: "LOGOUT".to_string(),
                entity_type: "USER".to_string(),
                entity_id: session.id,
                before_state: None,
                after_state: None,
            },
        )
        .await?;
    }
    let cleared = build_clear_session_cookie_for(&state.config);
    Ok((jar.add(cleared), Json(json!({ "ok": true }))).into_response())
}

pub async fn me(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    let token = extract_session_token(&jar);
    match resolve_session_from_token(&state.pool, &state.config, token).await {
        Some(user) => (StatusCode::OK, Json(json!({ "user": user }))).into_response(),
        None => (StatusCode::UNAUTHORIZED, Json(json!({ "user": null }))).into_response(),
    }
}

pub async fn get_security(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = extract_session_token(&jar);
    let session = require_api_session(&state.pool, &state.config, token, None).await?;

    let sec_rate = state.rate_limiter.check(
        &format!("security-action:{}", session.id),
        20,
        5 * 60 * 1000,
    );
    if !sec_rate.allowed {
        return Err(AppError::RateLimited {
            message: format!(
                "Too many security actions. Try again in {}s.",
                sec_rate.retry_after_seconds
            ),
            retry_after_seconds: sec_rate.retry_after_seconds,
        });
    }

    let row: (bool,) = sqlx::query_as(r#"SELECT "mfaEnabled" FROM "User" WHERE id = $1"#)
        .bind(&session.id)
        .fetch_one(&state.pool)
        .await?;

    let passkeys: Vec<(String, String, chrono::DateTime<Utc>, Option<chrono::DateTime<Utc>>)> =
        sqlx::query_as(
            r#"SELECT id, "deviceName", "createdAt", "lastUsedAt" FROM "WebAuthnCredential" WHERE "userId" = $1 ORDER BY "createdAt" DESC"#,
        )
        .bind(&session.id)
        .fetch_all(&state.pool)
        .await?;

    let pk_json: Vec<_> = passkeys
        .into_iter()
        .map(|(id, device_name, created_at, last_used_at)| {
            json!({
                "id": id,
                "deviceName": device_name,
                "createdAt": created_at,
                "lastUsedAt": last_used_at,
            })
        })
        .collect();

    Ok(Json(json!({
        "mfaEnabled": row.0,
        "passkeys": pk_json
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityActionBody {
    pub action: String,
    pub code: Option<String>,
    pub current_password: Option<String>,
    pub new_password: Option<String>,
}

pub async fn post_security(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<SecurityActionBody>,
) -> AppResult<Response> {
    let token = extract_session_token(&jar);
    let session = require_api_session(&state.pool, &state.config, token, None).await?;

    let sec_rate = state.rate_limiter.check(
        &format!("security-action:{}", session.id),
        20,
        5 * 60 * 1000,
    );
    if !sec_rate.allowed {
        return Err(AppError::RateLimited {
            message: format!(
                "Too many security actions. Try again in {}s.",
                sec_rate.retry_after_seconds
            ),
            retry_after_seconds: sec_rate.retry_after_seconds,
        });
    }

    match body.action.as_str() {
        "setup_mfa" => {
            let row: (bool, String) =
                sqlx::query_as(r#"SELECT "mfaEnabled", "passwordHash" FROM "User" WHERE id = $1"#)
                    .bind(&session.id)
                    .fetch_one(&state.pool)
                    .await?;

            if row.0 {
                return Err(AppError::Conflict(
                    "MFA is already enabled. Disable it first.".to_string(),
                ));
            }

            let cur_pw = body.current_password.as_deref().unwrap_or("");
            if cur_pw.is_empty() || !verify_password(cur_pw, &row.1) {
                return Err(AppError::Unauthorized(
                    "Current password is incorrect.".to_string(),
                ));
            }

            let secret = generate_totp_secret();
            let encrypted = encrypt_secret(&state.config, &secret);

            let mut tx = state.pool.begin().await?;
            sqlx::query(
                r#"UPDATE "User" SET "mfaPendingSecret" = $1, "updatedAt" = NOW() WHERE id = $2"#,
            )
            .bind(&encrypted)
            .bind(&session.id)
            .execute(&mut *tx)
            .await?;

            append_audit_in_tx(
                &mut tx,
                AuditInput {
                    actor_id: Some(session.id.clone()),
                    actor_email: session.email.clone(),
                    action: "MFA_SETUP_STARTED".to_string(),
                    entity_type: "USER".to_string(),
                    entity_id: session.id.clone(),
                    before_state: None,
                    after_state: Some(json!({ "mfaSetupStarted": true })),
                },
            )
            .await?;
            tx.commit().await?;

            let otpauth_uri = build_otpauth_uri(&session.email, &secret, "Aegis");
            let qr_data_url = qrcode::QrCode::new(otpauth_uri.as_bytes())
                .ok()
                .map(|code| {
                    let svg = code
                        .render::<qrcode::render::svg::Color<'_>>()
                        .min_dimensions(180, 180)
                        .build();
                    format!(
                        "data:image/svg+xml;base64,{}",
                        base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            svg.as_bytes(),
                        )
                    )
                });
            Ok(Json(json!({
                "secret": secret,
                "otpauthUri": otpauth_uri,
                "qrDataUrl": qr_data_url,
            }))
            .into_response())
        }
        "verify_mfa" => {
            let totp_rate =
                state
                    .rate_limiter
                    .check(&format!("totp-user:{}", session.id), 5, 5 * 60 * 1000);
            if !totp_rate.allowed {
                return Err(AppError::RateLimited {
                    message: format!(
                        "Too many MFA attempts. Try again in {}s.",
                        totp_rate.retry_after_seconds
                    ),
                    retry_after_seconds: totp_rate.retry_after_seconds,
                });
            }

            let code = body.code.unwrap_or_default();
            let row: (Option<String>,) =
                sqlx::query_as(r#"SELECT "mfaPendingSecret" FROM "User" WHERE id = $1"#)
                    .bind(&session.id)
                    .fetch_one(&state.pool)
                    .await?;

            let Some(pending_encrypted) = row.0 else {
                return Err(AppError::BadRequest(
                    "MFA setup has not been initiated.".to_string(),
                ));
            };
            let secret = decrypt_secret(&state.config, Some(&pending_encrypted));
            if secret.is_empty() {
                return Err(AppError::BadRequest(
                    "MFA setup has not been initiated.".to_string(),
                ));
            }
            let check =
                verify_totp_code_with_step(&secret, &code, 1, Utc::now().timestamp_millis(), None);
            let Some(step) = check.step.filter(|_| check.valid) else {
                return Err(AppError::BadRequest(
                    "Invalid 6-digit authenticator code.".to_string(),
                ));
            };

            let mut tx = state.pool.begin().await?;
            sqlx::query(
                r#"
                UPDATE "User"
                SET "mfaSecret" = $1, "mfaPendingSecret" = NULL, "mfaEnabled" = true,
                    "lastTotpStep" = $2, "updatedAt" = NOW()
                WHERE id = $3
                "#,
            )
            .bind(&pending_encrypted)
            .bind(step as i32)
            .bind(&session.id)
            .execute(&mut *tx)
            .await?;

            append_audit_in_tx(
                &mut tx,
                AuditInput {
                    actor_id: Some(session.id.clone()),
                    actor_email: session.email.clone(),
                    action: "MFA_ENABLED".to_string(),
                    entity_type: "USER".to_string(),
                    entity_id: session.id.clone(),
                    before_state: Some(json!({ "mfaEnabled": false })),
                    after_state: Some(json!({ "mfaEnabled": true })),
                },
            )
            .await?;
            tx.commit().await?;

            Ok(Json(json!({ "ok": true, "mfaEnabled": true })).into_response())
        }
        "disable_mfa" => {
            let totp_rate =
                state
                    .rate_limiter
                    .check(&format!("totp-user:{}", session.id), 5, 5 * 60 * 1000);
            if !totp_rate.allowed {
                return Err(AppError::RateLimited {
                    message: format!(
                        "Too many MFA attempts. Try again in {}s.",
                        totp_rate.retry_after_seconds
                    ),
                    retry_after_seconds: totp_rate.retry_after_seconds,
                });
            }

            let pw = body.current_password.unwrap_or_default();
            let code = body.code.unwrap_or_default();
            let row: (String, bool, Option<String>, Option<i32>) = sqlx::query_as(
                r#"SELECT "passwordHash", "mfaEnabled", "mfaSecret", "lastTotpStep" FROM "User" WHERE id = $1"#,
            )
            .bind(&session.id)
            .fetch_one(&state.pool)
            .await?;

            if !verify_password(&pw, &row.0) {
                return Err(AppError::Unauthorized(
                    "Current password is incorrect.".to_string(),
                ));
            }
            if !row.1 || row.2.is_none() {
                return Err(AppError::BadRequest(
                    "MFA is not enabled for this account.".to_string(),
                ));
            }

            let secret = decrypt_secret(&state.config, row.2.as_deref());
            let totp_check = verify_totp_code_with_step(
                &secret,
                &code,
                1,
                Utc::now().timestamp_millis(),
                row.3.map(i64::from),
            );
            if !totp_check.valid || totp_check.step.is_none() {
                return Err(AppError::Unauthorized(
                    "Invalid or already-used 6-digit authenticator code.".to_string(),
                ));
            }

            let mut tx = state.pool.begin().await?;
            let updated: (i32,) = sqlx::query_as(
                r#"
                UPDATE "User"
                SET "mfaEnabled" = false, "mfaSecret" = NULL, "mfaPendingSecret" = NULL,
                    "lastTotpStep" = NULL, "sessionVersion" = "sessionVersion" + 1, "updatedAt" = NOW()
                WHERE id = $1
                RETURNING "sessionVersion"
                "#,
            )
            .bind(&session.id)
            .fetch_one(&mut *tx)
            .await?;

            append_audit_in_tx(
                &mut tx,
                AuditInput {
                    actor_id: Some(session.id.clone()),
                    actor_email: session.email.clone(),
                    action: "MFA_DISABLED".to_string(),
                    entity_type: "USER".to_string(),
                    entity_id: session.id.clone(),
                    before_state: Some(json!({ "mfaEnabled": true })),
                    after_state: Some(json!({ "mfaEnabled": false })),
                },
            )
            .await?;
            tx.commit().await?;

            let mut refreshed = session.clone();
            refreshed.session_version = updated.0;
            let cookie =
                create_session_cookie(&state.pool, &state.config, &refreshed, None, None).await?;

            Ok((
                jar.add(cookie),
                Json(json!({ "ok": true, "mfaEnabled": false })),
            )
                .into_response())
        }
        "change_password" => {
            let pw_rate = state
                .rate_limiter
                .peek(&format!("pw-change:{}", session.id), 5);
            if !pw_rate.allowed {
                return Err(AppError::RateLimited {
                    message: format!(
                        "Too many incorrect password attempts. Try again in {}s.",
                        pw_rate.retry_after_seconds
                    ),
                    retry_after_seconds: pw_rate.retry_after_seconds,
                });
            }

            let cur_pw = body.current_password.unwrap_or_default();
            let new_pw = body.new_password.unwrap_or_default();
            validate_new_password(&new_pw, &session.email).map_err(AppError::BadRequest)?;
            check_hibp_range_if_enabled(&new_pw)
                .await
                .map_err(AppError::BadRequest)?;
            let row: (String,) =
                sqlx::query_as(r#"SELECT "passwordHash" FROM "User" WHERE id = $1"#)
                    .bind(&session.id)
                    .fetch_one(&state.pool)
                    .await?;
            if !verify_password(&cur_pw, &row.0) {
                state
                    .rate_limiter
                    .check(&format!("pw-change:{}", session.id), 5, 15 * 60 * 1000);
                return Err(AppError::Unauthorized(
                    "Current password is incorrect.".to_string(),
                ));
            }
            let new_hash = hash_password(&new_pw);

            let mut tx = state.pool.begin().await?;
            let updated: (i32,) = sqlx::query_as(
                r#"
                UPDATE "User"
                SET "passwordHash" = $1, "sessionVersion" = "sessionVersion" + 1, "mustChangePassword" = false, "updatedAt" = NOW()
                WHERE id = $2
                RETURNING "sessionVersion"
                "#,
            )
            .bind(&new_hash)
            .bind(&session.id)
            .fetch_one(&mut *tx)
            .await?;

            append_audit_in_tx(
                &mut tx,
                AuditInput {
                    actor_id: Some(session.id.clone()),
                    actor_email: session.email.clone(),
                    action: "PASSWORD_CHANGED".to_string(),
                    entity_type: "USER".to_string(),
                    entity_id: session.id.clone(),
                    before_state: None,
                    after_state: Some(json!({ "passwordChanged": true })),
                },
            )
            .await?;
            tx.commit().await?;

            let mut refreshed = session.clone();
            refreshed.session_version = updated.0;
            refreshed.must_change_password = false;
            let cookie =
                create_session_cookie(&state.pool, &state.config, &refreshed, None, None).await?;

            Ok((jar.add(cookie), Json(json!({ "ok": true }))).into_response())
        }
        _ => Err(AppError::BadRequest(
            "Unsupported security action.".to_string(),
        )),
    }
}

pub async fn list_sessions(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = extract_session_token(&jar);
    let session = require_api_session(&state.pool, &state.config, token, None).await?;

    let sec_rate = state.rate_limiter.check(
        &format!("security-action:{}", session.id),
        20,
        5 * 60 * 1000,
    );
    if !sec_rate.allowed {
        return Err(AppError::RateLimited {
            message: format!(
                "Too many security actions. Try again in {}s.",
                sec_rate.retry_after_seconds
            ),
            retry_after_seconds: sec_rate.retry_after_seconds,
        });
    }

    let rows: Vec<(
        String,
        chrono::DateTime<Utc>,
        chrono::DateTime<Utc>,
        chrono::DateTime<Utc>,
        Option<String>,
        Option<String>,
    )> = sqlx::query_as(
        r#"
        SELECT id, "createdAt", "lastSeenAt", "expiresAt", "userAgent", ip
        FROM "Session"
        WHERE "userId" = $1 AND "revokedAt" IS NULL AND "expiresAt" > NOW()
        ORDER BY "lastSeenAt" DESC
        "#,
    )
    .bind(&session.id)
    .fetch_all(&state.pool)
    .await?;

    let sessions: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "createdAt": r.1,
                "lastSeenAt": r.2,
                "expiresAt": r.3,
                "userAgent": r.4,
                "ip": r.5,
            })
        })
        .collect();

    Ok(Json(json!({ "sessions": sessions })).into_response())
}

#[derive(Deserialize)]
pub struct RevokeSessionQuery {
    pub id: Option<String>,
}

pub async fn revoke_sessions(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<RevokeSessionQuery>,
) -> AppResult<Response> {
    let token = extract_session_token(&jar);
    let session = require_api_session(&state.pool, &state.config, token, None).await?;

    let sec_rate = state.rate_limiter.check(
        &format!("security-action:{}", session.id),
        20,
        5 * 60 * 1000,
    );
    if !sec_rate.allowed {
        return Err(AppError::RateLimited {
            message: format!(
                "Too many security actions. Try again in {}s.",
                sec_rate.retry_after_seconds
            ),
            retry_after_seconds: sec_rate.retry_after_seconds,
        });
    }

    if let Some(ref sid) = q.id {
        sqlx::query(
            r#"UPDATE "Session" SET "revokedAt" = NOW() WHERE id = $1 AND "userId" = $2 AND "revokedAt" IS NULL"#,
        )
        .bind(sid)
        .bind(&session.id)
        .execute(&state.pool)
        .await?;
    } else {
        sqlx::query(
            r#"UPDATE "Session" SET "revokedAt" = NOW() WHERE "userId" = $1 AND "revokedAt" IS NULL"#,
        )
        .bind(&session.id)
        .execute(&state.pool)
        .await?;
    }

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn sso_initiate(State(_state): State<AppState>) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({ "error": "SSO is not implemented." })),
    )
        .into_response()
}

pub async fn sso_callback(State(_state): State<AppState>) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({ "error": "SSO is not implemented." })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRegisterVerifyBody {
    pub challenge_token: String,
    pub device_name: Option<String>,
    pub credential: webauthn_rs::prelude::RegisterPublicKeyCredential,
}

#[derive(Deserialize)]
pub struct DeletePasskeyQuery {
    pub id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyAuthVerifyBody {
    pub challenge_token: String,
    pub credential: webauthn_rs::prelude::PublicKeyCredential,
}

pub async fn passkey_options(
    State(state): State<AppState>,
    jar: CookieJar,
    body: Option<Json<StepUpBody>>,
) -> AppResult<Response> {
    let token = extract_session_token(&jar);
    let session = require_api_session(&state.pool, &state.config, token, None).await?;

    let sec_rate = state.rate_limiter.check(
        &format!("security-action:{}", session.id),
        20,
        5 * 60 * 1000,
    );
    if !sec_rate.allowed {
        return Err(AppError::RateLimited {
            message: format!(
                "Too many security actions. Try again in {}s.",
                sec_rate.retry_after_seconds
            ),
            retry_after_seconds: sec_rate.retry_after_seconds,
        });
    }

    require_step_up(
        &state.pool,
        &state.config,
        &state.rate_limiter,
        &session,
        body.as_ref().and_then(|b| b.current_password.as_deref()),
        body.as_ref().and_then(|b| b.code.as_deref()),
    )
    .await?;

    let webauthn = build_webauthn(&state.config)?;
    let existing_rows: Vec<(Option<serde_json::Value>,)> =
        sqlx::query_as(r#"SELECT "passkeyJson" FROM "WebAuthnCredential" WHERE "userId" = $1"#)
            .bind(&session.id)
            .fetch_all(&state.pool)
            .await?;

    if existing_rows.len() >= 10 {
        return Err(AppError::BadRequest(
            "Maximum of 10 passkeys per account reached.".to_string(),
        ));
    }

    let exclude_credentials: Vec<webauthn_rs::prelude::CredentialID> = existing_rows
        .into_iter()
        .filter_map(|(v,)| v)
        .filter_map(|v| serde_json::from_value::<webauthn_rs::prelude::Passkey>(v).ok())
        .map(|pk| pk.cred_id().clone())
        .collect();
    let exclude_opt = if exclude_credentials.is_empty() {
        None
    } else {
        Some(exclude_credentials)
    };

    let user_uid = user_unique_id(&session.id);
    let (ccr, reg_state) = webauthn
        .start_passkey_registration(user_uid, &session.email, &session.name, exclude_opt)
        .map_err(|e| {
            AppError::Internal(anyhow::anyhow!("WebAuthn registration start failed: {e}"))
        })?;

    let mut ch_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut ch_bytes);
    let challenge_token = hex::encode(ch_bytes);
    let state_json = serde_json::to_value(&reg_state)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Serialize registration state: {e}")))?;

    sqlx::query(
        r#"
        INSERT INTO "AuthChallenge" (id, challenge, "userId", "sessionId", type, "stateJson", "expiresAt", "createdAt")
        VALUES ($1, $2, $3, $4, 'WEBAUTHN_REG', $5, $6, NOW())
        "#,
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&challenge_token)
    .bind(&session.id)
    .bind(&session.sid)
    .bind(&state_json)
    .bind(Utc::now() + Duration::minutes(5))
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({
        "challengeToken": challenge_token,
        "publicKey": ccr.public_key,
    }))
    .into_response())
}

pub async fn complete_passkey_registration(
    pool: &sqlx::PgPool,
    cfg: &crate::config::AppConfig,
    session: &SessionUser,
    cred_id_b64: &str,
    passkey_json: serde_json::Value,
    device_name: String,
) -> AppResult<(String, Cookie<'static>)> {
    let mut tx = pool.begin().await?;

    let count: (i64,) =
        sqlx::query_as(r#"SELECT COUNT(*) FROM "WebAuthnCredential" WHERE "userId" = $1"#)
            .bind(&session.id)
            .fetch_one(&mut *tx)
            .await?;
    if count.0 >= 10 {
        return Err(AppError::BadRequest(
            "Maximum of 10 passkeys per account reached.".to_string(),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "WebAuthnCredential"
          (id, "userId", "credentialId", "publicKeySpki", "passkeyJson", "deviceName", "createdAt")
        VALUES ($1, $2, $3, 'WEBAUTHN_JSON', $4, $5, NOW())
        "#,
    )
    .bind(&id)
    .bind(&session.id)
    .bind(cred_id_b64)
    .bind(&passkey_json)
    .bind(&device_name)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        UPDATE "Session"
        SET "revokedAt" = NOW()
        WHERE "userId" = $1 AND id <> $2 AND "revokedAt" IS NULL
        "#,
    )
    .bind(&session.id)
    .bind(&session.sid)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id.clone()),
            actor_email: session.email.clone(),
            action: "PASSKEY_REGISTERED".to_string(),
            entity_type: "WEBAUTHN_CREDENTIAL".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(json!({ "deviceName": device_name })),
        },
    )
    .await?;
    tx.commit().await?;

    let _ = dispatch_alert(
        pool,
        cfg,
        DispatchAlertInput {
            event_type: "PASSKEY_REGISTERED".to_string(),
            title: format!("Passkey registered for {}", session.email),
            message: format!(
                "User {} registered passkey \"{}\" and other active sessions were revoked.",
                session.email, device_name
            ),
            severity: "MEDIUM".to_string(),
            entity_type: Some("WEBAUTHN_CREDENTIAL".to_string()),
            entity_id: Some(id.clone()),
        },
    )
    .await;

    let token = encode_session_with_sid(cfg, session, &session.sid);
    let cookie = Cookie::build((session_cookie_name(cfg), token))
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(cfg.is_production && !cfg.allow_insecure_http)
        .path("/")
        .max_age(time::Duration::seconds(SESSION_MAX_AGE_SECONDS))
        .build();

    Ok((id, cookie))
}

pub async fn passkey_verify(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<PasskeyRegisterVerifyBody>,
) -> AppResult<Response> {
    let token = extract_session_token(&jar);
    let session = require_api_session(&state.pool, &state.config, token, None).await?;

    let sec_rate = state.rate_limiter.check(
        &format!("security-action:{}", session.id),
        20,
        5 * 60 * 1000,
    );
    if !sec_rate.allowed {
        return Err(AppError::RateLimited {
            message: format!(
                "Too many security actions. Try again in {}s.",
                sec_rate.retry_after_seconds
            ),
            retry_after_seconds: sec_rate.retry_after_seconds,
        });
    }

    if session.sid.is_empty() {
        return Err(AppError::Unauthorized(
            "Active session identifier is required.".to_string(),
        ));
    }

    let consumed: Option<(Option<serde_json::Value>,)> = sqlx::query_as(
        r#"
        DELETE FROM "AuthChallenge"
        WHERE challenge = $1 AND "userId" = $2 AND "sessionId" = $3 AND type = 'WEBAUTHN_REG' AND "expiresAt" > NOW()
        RETURNING "stateJson"
        "#,
    )
    .bind(body.challenge_token.trim())
    .bind(&session.id)
    .bind(&session.sid)
    .fetch_optional(&state.pool)
    .await?;

    let Some((Some(state_json),)) = consumed else {
        return Err(AppError::Unauthorized(
            "Passkey registration challenge expired or invalid.".to_string(),
        ));
    };

    let reg_state: webauthn_rs::prelude::PasskeyRegistration =
        serde_json::from_value(state_json)
            .map_err(|_| AppError::BadRequest("Invalid registration state.".to_string()))?;

    let webauthn = build_webauthn(&state.config)?;
    let passkey = webauthn
        .finish_passkey_registration(&body.credential, &reg_state)
        .map_err(|_| AppError::BadRequest("Passkey verification failed.".to_string()))?;

    let cred_id_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        passkey.cred_id().as_ref(),
    );
    let passkey_json = serde_json::to_value(&passkey)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Serialize passkey: {e}")))?;

    let device_name = body
        .device_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect::<String>())
        .unwrap_or_else(|| "Passkey".to_string());

    let (id, cookie) = complete_passkey_registration(
        &state.pool,
        &state.config,
        &session,
        &cred_id_b64,
        passkey_json,
        device_name.clone(),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        jar.add(cookie),
        Json(json!({ "ok": true, "id": id, "deviceName": device_name })),
    )
        .into_response())
}

pub async fn delete_passkey(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<DeletePasskeyQuery>,
    body: Option<Json<StepUpBody>>,
) -> AppResult<Response> {
    let token = extract_session_token(&jar);
    let session = require_api_session(&state.pool, &state.config, token, None).await?;

    require_step_up(
        &state.pool,
        &state.config,
        &state.rate_limiter,
        &session,
        body.as_ref().and_then(|b| b.current_password.as_deref()),
        body.as_ref().and_then(|b| b.code.as_deref()),
    )
    .await?;

    let mut tx = state.pool.begin().await?;
    let before: Option<(String,)> = sqlx::query_as(
        r#"SELECT "deviceName" FROM "WebAuthnCredential" WHERE id = $1 AND "userId" = $2 FOR UPDATE"#,
    )
    .bind(&q.id)
    .bind(&session.id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((device_name,)) = before else {
        return Err(AppError::NotFound("Passkey not found.".to_string()));
    };

    sqlx::query(r#"DELETE FROM "WebAuthnCredential" WHERE id = $1 AND "userId" = $2"#)
        .bind(&q.id)
        .bind(&session.id)
        .execute(&mut *tx)
        .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id.clone()),
            actor_email: session.email.clone(),
            action: "PASSKEY_DELETED".to_string(),
            entity_type: "WEBAUTHN_CREDENTIAL".to_string(),
            entity_id: q.id.clone(),
            before_state: Some(json!({ "deviceName": device_name })),
            after_state: None,
        },
    )
    .await?;
    tx.commit().await?;

    let _ = dispatch_alert(
        &state.pool,
        &state.config,
        DispatchAlertInput {
            event_type: "PASSKEY_DELETED".to_string(),
            title: format!("Passkey deleted for {}", session.email),
            message: format!(
                "User {} deleted passkey \"{}\".",
                session.email, device_name
            ),
            severity: "MEDIUM".to_string(),
            entity_type: Some("WEBAUTHN_CREDENTIAL".to_string()),
            entity_id: Some(q.id),
        },
    )
    .await;

    Ok(Json(json!({ "ok": true })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyLoginOptionsBody {
    pub email: Option<String>,
}

pub async fn passkey_login_options(
    State(state): State<AppState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Option<Json<PasskeyLoginOptionsBody>>,
) -> AppResult<Response> {
    if let Some(ref ip_addr) = resolve_client_ip(&headers, peer.map(|c| c.0.0), &state.config) {
        let rate = state
            .rate_limiter
            .check(&format!("passkey-login:{ip_addr}"), 20, 5 * 60 * 1000);
        if !rate.allowed {
            return Err(AppError::RateLimited {
                message: format!(
                    "Too many sign-in attempts. Try again in {}s.",
                    rate.retry_after_seconds
                ),
                retry_after_seconds: rate.retry_after_seconds,
            });
        }
    }

    let email_filter = body
        .and_then(|Json(b)| b.email)
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let cred_rows: Vec<(Option<serde_json::Value>,)> = if let Some(ref email) = email_filter {
        sqlx::query_as(
            r#"
            SELECT w."passkeyJson"
            FROM "WebAuthnCredential" w
            JOIN "User" u ON u.id = w."userId"
            WHERE LOWER(u.email) = $1 AND u."isActive" = true AND w."passkeyJson" IS NOT NULL
            "#,
        )
        .bind(email)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"
            SELECT w."passkeyJson"
            FROM "WebAuthnCredential" w
            JOIN "User" u ON u.id = w."userId"
            WHERE u."isActive" = true AND w."passkeyJson" IS NOT NULL
            LIMIT 200
            "#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let passkeys: Vec<webauthn_rs::prelude::Passkey> = cred_rows
        .into_iter()
        .filter_map(|(v,)| v)
        .filter_map(|v| serde_json::from_value::<webauthn_rs::prelude::Passkey>(v).ok())
        .collect();

    if passkeys.is_empty() {
        return Err(AppError::BadRequest(
            "No passkeys are registered for sign-in.".to_string(),
        ));
    }

    let webauthn = build_webauthn(&state.config)?;
    let (rcr, auth_state) = webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("WebAuthn auth start failed: {e}")))?;

    let mut ch_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut ch_bytes);
    let challenge_token = hex::encode(ch_bytes);
    let state_json = serde_json::to_value(&auth_state)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Serialize auth state: {e}")))?;

    sqlx::query(
        r#"
        INSERT INTO "AuthChallenge" (id, challenge, "userId", type, "stateJson", "expiresAt", "createdAt")
        VALUES ($1, $2, NULL, 'WEBAUTHN_AUTH', $3, $4, NOW())
        "#,
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&challenge_token)
    .bind(&state_json)
    .bind(Utc::now() + Duration::minutes(5))
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({
        "challengeToken": challenge_token,
        "publicKey": rcr.public_key,
    }))
    .into_response())
}

pub async fn passkey_login_verify(
    State(state): State<AppState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(body): Json<PasskeyAuthVerifyBody>,
) -> AppResult<Response> {
    let ip = resolve_client_ip(&headers, peer.map(|c| c.0.0), &state.config);
    if let Some(ref ip_addr) = ip {
        let rate = state
            .rate_limiter
            .check(&format!("passkey-login:{ip_addr}"), 20, 5 * 60 * 1000);
        if !rate.allowed {
            return Err(AppError::RateLimited {
                message: format!(
                    "Too many sign-in attempts. Try again in {}s.",
                    rate.retry_after_seconds
                ),
                retry_after_seconds: rate.retry_after_seconds,
            });
        }
    }

    let consumed: Option<(Option<serde_json::Value>,)> = sqlx::query_as(
        r#"
        DELETE FROM "AuthChallenge"
        WHERE challenge = $1 AND type = 'WEBAUTHN_AUTH' AND "expiresAt" > NOW()
        RETURNING "stateJson"
        "#,
    )
    .bind(body.challenge_token.trim())
    .fetch_optional(&state.pool)
    .await?;

    let Some((Some(state_json),)) = consumed else {
        return Err(AppError::Unauthorized(
            "Passkey challenge expired or invalid.".to_string(),
        ));
    };

    let auth_state: webauthn_rs::prelude::PasskeyAuthentication =
        serde_json::from_value(state_json)
            .map_err(|_| AppError::Unauthorized("Invalid authentication state.".to_string()))?;

    let cred_id_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        body.credential.raw_id.as_ref(),
    );

    let row: Option<(
        String,
        Option<serde_json::Value>,
        String,
        String,
        String,
        bool,
        Option<String>,
        i32,
        String,
        bool,
    )> = sqlx::query_as(
        r#"
        SELECT w.id, w."passkeyJson", u.id, u.email, u.name, u."isActive",
               u."businessUnitId", u."sessionVersion", r.code::text, u."mustChangePassword"
        FROM "WebAuthnCredential" w
        JOIN "User" u ON u.id = w."userId"
        JOIN "Role" r ON r.id = u."roleId"
        WHERE w."credentialId" = $1
        "#,
    )
    .bind(&cred_id_b64)
    .fetch_optional(&state.pool)
    .await?;

    let Some((
        cred_row_id,
        Some(pk_json),
        user_id,
        email,
        name,
        is_active,
        bu_id,
        sess_ver,
        role_str,
        must_change_password,
    )) = row
    else {
        return Err(AppError::Unauthorized(
            "Passkey not recognised.".to_string(),
        ));
    };

    if !is_active {
        return Err(AppError::Unauthorized("Account is disabled.".to_string()));
    }

    let mut passkey: webauthn_rs::prelude::Passkey = serde_json::from_value(pk_json)
        .map_err(|_| AppError::Unauthorized("Invalid stored passkey.".to_string()))?;

    let webauthn = build_webauthn(&state.config)?;
    let auth_result = webauthn
        .finish_passkey_authentication(&body.credential, &auth_state)
        .map_err(|_| AppError::Unauthorized("Passkey verification failed.".to_string()))?;

    passkey.update_credential(&auth_result);
    let updated_pk_json = serde_json::to_value(&passkey)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Serialize passkey: {e}")))?;

    sqlx::query(
        r#"UPDATE "WebAuthnCredential" SET "passkeyJson" = $1, "lastUsedAt" = NOW() WHERE id = $2"#,
    )
    .bind(&updated_pk_json)
    .bind(&cred_row_id)
    .execute(&state.pool)
    .await?;

    let role = RoleCode::from_str_opt(&role_str).unwrap_or(RoleCode::Executive);
    let session_user = SessionUser {
        id: user_id.clone(),
        email: email.clone(),
        name,
        role,
        business_unit_id: bu_id,
        session_version: sess_ver,
        must_change_password,
        sid: String::new(),
    };

    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let cookie =
        create_session_cookie(&state.pool, &state.config, &session_user, ua, ip.as_deref()).await?;

    write_audit_log(
        &state.pool,
        AuditInput {
            actor_id: Some(user_id.clone()),
            actor_email: email,
            action: "LOGIN_PASSKEY".to_string(),
            entity_type: "USER".to_string(),
            entity_id: user_id,
            before_state: None,
            after_state: Some(json!({ "role": role, "credentialId": cred_row_id })),
        },
    )
    .await?;

    Ok((jar.add(cookie), Json(json!({ "user": session_user }))).into_response())
}
