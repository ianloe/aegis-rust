use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    ai::provider_client::{
        AI_PROVIDER_CONFIG_KEY, AiProviderConfig, AiProviderType, generate_ai_completion,
        get_stored_ai_config, mask_ai_config,
    },
    audit::{AuditInput, append_audit_in_tx, verify_audit_log_chain, write_audit_log},
    auth::{
        password::hash_password,
        password_policy::{check_hibp_range_if_enabled, validate_new_password},
        session::require_api_session,
        step_up::require_step_up,
    },
    error::{AppError, AppResult},
    governance::alerts::{DispatchAlertInput, dispatch_alert, run_governance_digest_alerts},
    models::{AlertChannel, RoleCode},
    rbac::Permission,
    security::{secret_crypto::encrypt_secret, url_guard::validate_safe_outbound_url},
    state::AppState,
};

pub async fn get_admin_config(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let configs: Vec<(String, Value, String)> = sqlx::query_as(
        r#"SELECT key, "valueJson", description FROM "GovernanceConfig" ORDER BY key ASC"#,
    )
    .fetch_all(&state.pool)
    .await?;

    let criteria: Vec<(String, String, String, String, String, Value, bool, bool)> =
        sqlx::query_as(
            r#"SELECT id, dimension::text, code, title, description, "rubricJson", "isPlaceholder", "isActive" FROM "FrameCriterion" ORDER BY "sortOrder" ASC"#,
        )
        .fetch_all(&state.pool)
        .await?;

    let profiles: Vec<(String, String, String, String, String, String, Value, bool)> =
        sqlx::query_as(
            r#"SELECT id, code::text, name, description, "governanceConsequence", "requiredAction", "ruleConfigJson", "isPlaceholder" FROM "PerformanceProfile" ORDER BY "sortOrder" ASC"#,
        )
        .fetch_all(&state.pool)
        .await?;

    Ok(Json(json!({
        "configs": configs.into_iter().map(|c| json!({ "key": c.0, "valueJson": c.1, "description": c.2 })).collect::<Vec<_>>(),
        "criteria": criteria.into_iter().map(|c| json!({
            "id": c.0, "dimension": c.1, "code": c.2, "title": c.3,
            "description": c.4, "rubricJson": c.5, "isPlaceholder": c.6, "isActive": c.7
        })).collect::<Vec<_>>(),
        "profiles": profiles.into_iter().map(|p| json!({
            "id": p.0, "code": p.1, "name": p.2, "description": p.3,
            "governanceConsequence": p.4, "requiredAction": p.5, "ruleConfigJson": p.6, "isPlaceholder": p.7
        })).collect::<Vec<_>>(),
    }))
    .into_response())
}

pub async fn patch_admin_config(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<Value>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let patch_type = body
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("GOVERNANCE_CONFIG");

    let mut tx = state.pool.begin().await?;

    match patch_type {
        "GOVERNANCE_CONFIG" => {
            let key = body
                .get("key")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::BadRequest("Config key is required.".to_string()))?;
            if key == AI_PROVIDER_CONFIG_KEY {
                return Err(AppError::BadRequest(
                    "AI provider settings must be updated via /api/ai/config.".to_string(),
                ));
            }
            let value_json = body
                .get("valueJson")
                .cloned()
                .ok_or_else(|| AppError::BadRequest("valueJson is required.".to_string()))?;

            let before: Option<(Value,)> = sqlx::query_as(
                r#"SELECT "valueJson" FROM "GovernanceConfig" WHERE key = $1 FOR UPDATE"#,
            )
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;

            if before.is_none() {
                sqlx::query(
                    r#"INSERT INTO "GovernanceConfig" (id, key, "valueJson", description, "updatedById", "updatedAt") VALUES ($1, $2, $3, '', $4, NOW())"#,
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(key)
                .bind(&value_json)
                .bind(&session.id)
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query(
                    r#"UPDATE "GovernanceConfig" SET "valueJson" = $1, "updatedById" = $2, "updatedAt" = NOW() WHERE key = $3"#,
                )
                .bind(&value_json)
                .bind(&session.id)
                .bind(key)
                .execute(&mut *tx)
                .await?;
            }

            append_audit_in_tx(
                &mut tx,
                AuditInput {
                    actor_id: Some(session.id),
                    actor_email: session.email,
                    action: "CONFIG_UPDATED".to_string(),
                    entity_type: "GOVERNANCE_CONFIG".to_string(),
                    entity_id: key.to_string(),
                    before_state: before.map(|b| b.0),
                    after_state: Some(value_json),
                },
            )
            .await?;
        }
        "FRAME_CRITERION" => {
            let id = body
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| AppError::BadRequest("Criterion id is required.".to_string()))?;
            let title = body
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| s.len() >= 2)
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Criterion title must be at least 2 characters.".to_string(),
                    )
                })?;
            let description = body
                .get("description")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| s.len() >= 2)
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Criterion description must be at least 2 characters.".to_string(),
                    )
                })?;
            let rubric_json = body
                .get("rubricJson")
                .cloned()
                .ok_or_else(|| AppError::BadRequest("rubricJson is required.".to_string()))?;

            let before: Option<(String, String, Value, bool, bool)> = sqlx::query_as(
                r#"SELECT title, description, "rubricJson", "isPlaceholder", "isActive" FROM "FrameCriterion" WHERE id = $1 FOR UPDATE"#,
            )
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((prev_title, prev_desc, prev_rubric, prev_placeholder, prev_active)) = before
            else {
                return Err(AppError::NotFound("FRAME criterion not found.".to_string()));
            };

            let next_placeholder = body
                .get("isPlaceholder")
                .and_then(|v| v.as_bool())
                .unwrap_or(prev_placeholder);
            let next_active = body
                .get("isActive")
                .and_then(|v| v.as_bool())
                .unwrap_or(prev_active);

            sqlx::query(
                r#"
                UPDATE "FrameCriterion"
                SET title = $1, description = $2, "rubricJson" = $3, "isPlaceholder" = $4, "isActive" = $5
                WHERE id = $6
                "#,
            )
            .bind(title)
            .bind(description)
            .bind(&rubric_json)
            .bind(next_placeholder)
            .bind(next_active)
            .bind(id)
            .execute(&mut *tx)
            .await?;

            append_audit_in_tx(
                &mut tx,
                AuditInput {
                    actor_id: Some(session.id),
                    actor_email: session.email,
                    action: "UPDATE_FRAME_CRITERION".to_string(),
                    entity_type: "FRAME_CRITERION".to_string(),
                    entity_id: id.to_string(),
                    before_state: Some(json!({
                        "title": prev_title,
                        "description": prev_desc,
                        "rubricJson": prev_rubric,
                        "isPlaceholder": prev_placeholder,
                        "isActive": prev_active,
                    })),
                    after_state: Some(json!({
                        "title": title,
                        "description": description,
                        "rubricJson": rubric_json,
                        "isPlaceholder": next_placeholder,
                        "isActive": next_active,
                    })),
                },
            )
            .await?;
        }
        "PERFORMANCE_PROFILE" => {
            let id = body
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| AppError::BadRequest("Profile id is required.".to_string()))?;
            let consequence = body
                .get("governanceConsequence")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| s.len() >= 2)
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Governance consequence must be at least 2 characters.".to_string(),
                    )
                })?;
            let required_action = body
                .get("requiredAction")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| s.len() >= 2)
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Required action must be at least 2 characters.".to_string(),
                    )
                })?;
            let rule_config_json = body
                .get("ruleConfigJson")
                .cloned()
                .ok_or_else(|| AppError::BadRequest("ruleConfigJson is required.".to_string()))?;

            let before: Option<(String, String, Value, bool)> = sqlx::query_as(
                r#"SELECT "governanceConsequence", "requiredAction", "ruleConfigJson", "isPlaceholder" FROM "PerformanceProfile" WHERE id = $1 FOR UPDATE"#,
            )
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some((prev_cons, prev_act, prev_rule, prev_placeholder)) = before else {
                return Err(AppError::NotFound(
                    "Performance profile not found.".to_string(),
                ));
            };
            let next_placeholder = body
                .get("isPlaceholder")
                .and_then(|v| v.as_bool())
                .unwrap_or(prev_placeholder);

            sqlx::query(
                r#"
                UPDATE "PerformanceProfile"
                SET "governanceConsequence" = $1, "requiredAction" = $2, "ruleConfigJson" = $3, "isPlaceholder" = $4
                WHERE id = $5
                "#,
            )
            .bind(consequence)
            .bind(required_action)
            .bind(&rule_config_json)
            .bind(next_placeholder)
            .bind(id)
            .execute(&mut *tx)
            .await?;

            append_audit_in_tx(
                &mut tx,
                AuditInput {
                    actor_id: Some(session.id),
                    actor_email: session.email,
                    action: "UPDATE_PERFORMANCE_PROFILE".to_string(),
                    entity_type: "PERFORMANCE_PROFILE".to_string(),
                    entity_id: id.to_string(),
                    before_state: Some(json!({
                        "governanceConsequence": prev_cons,
                        "requiredAction": prev_act,
                        "ruleConfigJson": prev_rule,
                        "isPlaceholder": prev_placeholder,
                    })),
                    after_state: Some(json!({
                        "governanceConsequence": consequence,
                        "requiredAction": required_action,
                        "ruleConfigJson": rule_config_json,
                        "isPlaceholder": next_placeholder,
                    })),
                },
            )
            .await?;
        }
        _ => {
            return Err(AppError::BadRequest(
                "Invalid configuration patch type.".to_string(),
            ));
        }
    }

    tx.commit().await?;
    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn list_users(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let rows: Vec<(String, String, String, bool, String, Option<String>, DateTime<Utc>)> =
        sqlx::query_as(
            r#"
            SELECT u.id, u.email, u.name, u."isActive", r.code::text, u."businessUnitId", u."createdAt"
            FROM "User" u
            JOIN "Role" r ON r.id = u."roleId"
            ORDER BY u.email ASC
            "#,
        )
        .fetch_all(&state.pool)
        .await?;

    let users: Vec<_> = rows
        .into_iter()
        .map(|u| {
            json!({
                "id": u.0,
                "email": u.1,
                "name": u.2,
                "isActive": u.3,
                "role": u.4,
                "businessUnitId": u.5,
                "createdAt": u.6,
            })
        })
        .collect();

    Ok(Json(json!({ "users": users })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateUserBody {
    pub email: String,
    pub name: String,
    pub password: String,
    pub role_code: String,
    pub business_unit_id: Option<String>,
    pub current_password: Option<String>,
    pub code: Option<String>,
}

pub async fn create_user(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateUserBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let role = RoleCode::from_str_opt(&body.role_code)
        .ok_or_else(|| AppError::BadRequest("Invalid roleCode.".to_string()))?;
    if matches!(role, RoleCode::Admin | RoleCode::GovernanceOffice) {
        require_step_up(
            &state.pool,
            &state.config,
            &state.rate_limiter,
            &session,
            body.current_password.as_deref(),
            body.code.as_deref(),
        )
        .await?;
    }
    let email = body.email.trim().to_lowercase();
    let name = body.name.trim().to_string();
    validate_new_password(&body.password, &email).map_err(AppError::BadRequest)?;
    check_hibp_range_if_enabled(&body.password)
        .await
        .map_err(AppError::BadRequest)?;

    let mut tx = state.pool.begin().await?;
    let role_row: (String,) = sqlx::query_as(r#"SELECT id FROM "Role" WHERE code::text = $1"#)
        .bind(role.as_str())
        .fetch_one(&mut *tx)
        .await?;

    let id = uuid::Uuid::new_v4().to_string();
    let insert_res = sqlx::query(
        r#"
        INSERT INTO "User" (id, email, name, "passwordHash", "roleId", "businessUnitId", "isActive", "sessionVersion", "mustChangePassword", "createdAt", "updatedAt")
        VALUES ($1, $2, $3, $4, $5, $6, true, 1, true, NOW(), NOW())
        "#,
    )
    .bind(&id)
    .bind(&email)
    .bind(&name)
    .bind(hash_password(&body.password))
    .bind(&role_row.0)
    .bind(&body.business_unit_id)
    .execute(&mut *tx)
    .await;

    if let Err(err) = insert_res {
        if let sqlx::Error::Database(ref db_err) = err
            && db_err.code().as_deref() == Some("23505")
        {
            return Err(AppError::Conflict(
                "A user with this email already exists.".to_string(),
            ));
        }
        return Err(err.into());
    }

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id.clone()),
            actor_email: session.email.clone(),
            action: "USER_CREATED".to_string(),
            entity_type: "USER".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(json!({
                "email": email,
                "name": name,
                "role": role.as_str(),
                "businessUnitId": body.business_unit_id,
                "isActive": true,
            })),
        },
    )
    .await?;
    tx.commit().await?;

    if matches!(role, RoleCode::Admin | RoleCode::GovernanceOffice) {
        let _ = dispatch_alert(
            &state.pool,
            &state.config,
            DispatchAlertInput {
                event_type: "PRIVILEGED_USER_CREATED".to_string(),
                title: format!("Privileged user created: {email}"),
                message: format!(
                    "Administrator {} created {} with role {}.",
                    session.email,
                    email,
                    role.as_str()
                ),
                severity: "HIGH".to_string(),
                entity_type: Some("USER".to_string()),
                entity_id: Some(id.clone()),
            },
        )
        .await;
    }

    Ok((StatusCode::CREATED, Json(json!({ "ok": true, "id": id }))).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchUserBody {
    pub id: String,
    pub is_active: Option<bool>,
    pub role_code: Option<String>,
    pub current_password: Option<String>,
    pub code: Option<String>,
}

pub async fn patch_user(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<PatchUserBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let next_role = if let Some(ref rc) = body.role_code {
        Some(
            RoleCode::from_str_opt(rc)
                .ok_or_else(|| AppError::BadRequest("Invalid roleCode.".to_string()))?,
        )
    } else {
        None
    };

    if body.id == session.id {
        if body.is_active == Some(false) {
            return Err(AppError::BadRequest(
                "Administrators cannot deactivate their own account.".to_string(),
            ));
        }
        if let Some(nr) = next_role
            && nr != RoleCode::Admin
        {
            return Err(AppError::BadRequest(
                "Administrators cannot demote their own account.".to_string(),
            ));
        }
    }

    let mut tx = state.pool.begin().await?;
    let existing: Option<(bool, String, String)> = sqlx::query_as(
        r#"
        SELECT u."isActive", r.code::text, u.email
        FROM "User" u
        JOIN "Role" r ON r.id = u."roleId"
        WHERE u.id = $1
        FOR UPDATE OF u
        "#,
    )
    .bind(&body.id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((prev_active, prev_role_str, target_email)) = existing else {
        return Err(AppError::NotFound("User not found.".to_string()));
    };

    let final_active = body.is_active.unwrap_or(prev_active);
    let final_role_str = next_role
        .map(|r| r.as_str().to_string())
        .unwrap_or_else(|| prev_role_str.clone());

    let promoted_to_privileged = next_role.is_some_and(|r| {
        matches!(r, RoleCode::Admin | RoleCode::GovernanceOffice) && r.as_str() != prev_role_str
    });
    if promoted_to_privileged {
        require_step_up(
            &state.pool,
            &state.config,
            &state.rate_limiter,
            &session,
            body.current_password.as_deref(),
            body.code.as_deref(),
        )
        .await?;
    }

    if prev_active && prev_role_str == "ADMIN" && (!final_active || final_role_str != "ADMIN") {
        let other_admins: (i64,) = sqlx::query_as(
            r#"
            SELECT COUNT(*)
            FROM "User" u
            JOIN "Role" r ON r.id = u."roleId"
            WHERE u."isActive" = true AND r.code::text = 'ADMIN' AND u.id <> $1
            "#,
        )
        .bind(&body.id)
        .fetch_one(&mut *tx)
        .await?;
        if other_admins.0 == 0 {
            return Err(AppError::Conflict(
                "Cannot leave the organisation with zero active administrators.".to_string(),
            ));
        }
    }

    if let Some(active) = body.is_active {
        sqlx::query(
            r#"UPDATE "User" SET "isActive" = $1, "sessionVersion" = "sessionVersion" + 1, "updatedAt" = NOW() WHERE id = $2"#,
        )
        .bind(active)
        .bind(&body.id)
        .execute(&mut *tx)
        .await?;
    }
    if let Some(role) = next_role {
        let role_row: (String,) = sqlx::query_as(r#"SELECT id FROM "Role" WHERE code::text = $1"#)
            .bind(role.as_str())
            .fetch_one(&mut *tx)
            .await?;
        sqlx::query(
            r#"UPDATE "User" SET "roleId" = $1, "sessionVersion" = "sessionVersion" + 1, "updatedAt" = NOW() WHERE id = $2"#,
        )
        .bind(&role_row.0)
        .bind(&body.id)
        .execute(&mut *tx)
        .await?;
    }

    if body.is_active.is_some() && final_active != prev_active {
        let action = if final_active {
            "USER_ACTIVATED"
        } else {
            "USER_DEACTIVATED"
        };
        append_audit_in_tx(
            &mut tx,
            AuditInput {
                actor_id: Some(session.id.clone()),
                actor_email: session.email.clone(),
                action: action.to_string(),
                entity_type: "USER".to_string(),
                entity_id: body.id.clone(),
                before_state: Some(json!({ "email": target_email, "isActive": prev_active, "role": prev_role_str })),
                after_state: Some(json!({ "email": target_email, "isActive": final_active, "role": final_role_str })),
            },
        )
        .await?;
    }
    if next_role.is_some() && final_role_str != prev_role_str {
        append_audit_in_tx(
            &mut tx,
            AuditInput {
                actor_id: Some(session.id),
                actor_email: session.email,
                action: "USER_ROLE_CHANGED".to_string(),
                entity_type: "USER".to_string(),
                entity_id: body.id,
                before_state: Some(json!({ "email": target_email, "isActive": prev_active, "role": prev_role_str })),
                after_state: Some(json!({ "email": target_email, "isActive": final_active, "role": final_role_str })),
            },
        )
        .await?;
    }
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn list_business_units(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;

    let rows: Vec<(String, String, String, String, Option<String>, i64, i64)> = sqlx::query_as(
        r#"
        SELECT bu.id, bu.code, bu.name, bu.country, bu."headName",
               (SELECT COUNT(*) FROM "AIAsset" a WHERE a."businessUnitId" = bu.id),
               (SELECT COUNT(*) FROM "User" u WHERE u."businessUnitId" = bu.id)
        FROM "BusinessUnit" bu
        ORDER BY bu.name ASC
        "#,
    )
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(json!({
        "businessUnits": rows.into_iter().map(|r| json!({
            "id": r.0, "code": r.1, "name": r.2, "country": r.3, "headName": r.4,
            "_count": { "assets": r.5, "users": r.6 }
        })).collect::<Vec<_>>()
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateBuBody {
    pub code: String,
    pub name: String,
    pub country: String,
    pub head_name: Option<String>,
}

pub async fn create_business_unit(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateBuBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let code = body.code.trim().to_uppercase();
    let name = body.name.trim().to_string();
    let country = body.country.trim().to_string();
    if code.len() < 2 || name.len() < 2 || country.len() < 2 {
        return Err(AppError::BadRequest(
            "Invalid business unit details.".to_string(),
        ));
    }

    let mut tx = state.pool.begin().await?;
    let dup: (bool,) =
        sqlx::query_as(r#"SELECT EXISTS(SELECT 1 FROM "BusinessUnit" WHERE code = $1)"#)
            .bind(&code)
            .fetch_one(&mut *tx)
            .await?;
    if dup.0 {
        return Err(AppError::Conflict(format!(
            "A business unit with code \"{code}\" already exists."
        )));
    }

    let org: (String,) = sqlx::query_as(r#"SELECT id FROM "Organisation" LIMIT 1"#)
        .fetch_one(&mut *tx)
        .await?;
    let id = uuid::Uuid::new_v4().to_string();
    let head = body
        .head_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    sqlx::query(
        r#"INSERT INTO "BusinessUnit" (id, "organisationId", code, name, country, "headName", "createdAt", "updatedAt") VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW())"#,
    )
    .bind(&id)
    .bind(&org.0)
    .bind(&code)
    .bind(&name)
    .bind(&country)
    .bind(&head)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "BU_CREATED".to_string(),
            entity_type: "BUSINESS_UNIT".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(
                json!({ "code": code, "name": name, "country": country, "headName": head }),
            ),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(json!({ "ok": true, "id": id }))).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchBuBody {
    pub id: String,
    pub code: Option<String>,
    pub name: Option<String>,
    pub country: Option<String>,
    pub head_name: Option<String>,
}

pub async fn patch_business_unit(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<PatchBuBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let mut tx = state.pool.begin().await?;
    let before: Option<(String, String, String, Option<String>)> = sqlx::query_as(
        r#"SELECT code, name, country, "headName" FROM "BusinessUnit" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&body.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((prev_code, prev_name, prev_country, prev_head)) = before else {
        return Err(AppError::NotFound("Business unit not found.".to_string()));
    };

    let next_code = body
        .code
        .as_deref()
        .map(|s| s.trim().to_uppercase())
        .filter(|s| s.len() >= 2)
        .unwrap_or_else(|| prev_code.clone());
    if next_code != prev_code {
        let dup: (bool,) = sqlx::query_as(
            r#"SELECT EXISTS(SELECT 1 FROM "BusinessUnit" WHERE code = $1 AND id <> $2)"#,
        )
        .bind(&next_code)
        .bind(&body.id)
        .fetch_one(&mut *tx)
        .await?;
        if dup.0 {
            return Err(AppError::Conflict(format!(
                "A business unit with code \"{next_code}\" already exists."
            )));
        }
    }

    let next_name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() >= 2)
        .map(ToString::to_string)
        .unwrap_or_else(|| prev_name.clone());
    let next_country = body
        .country
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() >= 2)
        .map(ToString::to_string)
        .unwrap_or_else(|| prev_country.clone());
    let next_head = match body.head_name {
        Some(ref h) => {
            let t = h.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        None => prev_head.clone(),
    };

    sqlx::query(
        r#"
        UPDATE "BusinessUnit"
        SET code = $1, name = $2, country = $3, "headName" = $4, "updatedAt" = NOW()
        WHERE id = $5
        "#,
    )
    .bind(&next_code)
    .bind(&next_name)
    .bind(&next_country)
    .bind(&next_head)
    .bind(&body.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "UPDATE_BUSINESS_UNIT".to_string(),
            entity_type: "BUSINESS_UNIT".to_string(),
            entity_id: body.id.clone(),
            before_state: Some(json!({
                "code": prev_code, "name": prev_name, "country": prev_country, "headName": prev_head
            })),
            after_state: Some(json!({
                "code": next_code, "name": next_name, "country": next_country, "headName": next_head
            })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({
        "ok": true,
        "businessUnit": {
            "id": body.id,
            "code": next_code,
            "name": next_name,
            "country": next_country,
            "headName": next_head,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct DeleteBuQuery {
    pub id: Option<String>,
}

pub async fn delete_business_unit(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<DeleteBuQuery>,
    body: Option<Json<Value>>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let id =
        q.id.or_else(|| {
            body.and_then(|Json(v)| {
                v.get("id")
                    .and_then(|s| s.as_str())
                    .map(ToString::to_string)
            })
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("Business unit ID is required.".to_string()))?;

    let mut tx = state.pool.begin().await?;
    let existing: Option<(String, String, String, Option<String>)> = sqlx::query_as(
        r#"SELECT code, name, country, "headName" FROM "BusinessUnit" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((code, name, country, head)) = existing else {
        return Err(AppError::NotFound("Business unit not found.".to_string()));
    };

    let counts: (i64, i64) = sqlx::query_as(
        r#"
        SELECT
          (SELECT COUNT(*) FROM "AIAsset" WHERE "businessUnitId" = $1),
          (SELECT COUNT(*) FROM "User" WHERE "businessUnitId" = $1)
        "#,
    )
    .bind(&id)
    .fetch_one(&mut *tx)
    .await?;
    if counts.0 > 0 {
        return Err(AppError::Conflict(format!(
            "Cannot remove \"{name}\" because {} AI asset(s) are still assigned to it. Reassign those assets first.",
            counts.0
        )));
    }
    if counts.1 > 0 {
        return Err(AppError::Conflict(format!(
            "Cannot remove \"{name}\" because {} user(s) are scoped to it. Reassign those users first.",
            counts.1
        )));
    }

    sqlx::query(r#"DELETE FROM "BusinessUnit" WHERE id = $1"#)
        .bind(&id)
        .execute(&mut *tx)
        .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "DELETE_BUSINESS_UNIT".to_string(),
            entity_type: "BUSINESS_UNIT".to_string(),
            entity_id: id.clone(),
            before_state: Some(json!({
                "code": code, "name": name, "country": country, "headName": head
            })),
            after_state: None,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true, "deletedId": id })).into_response())
}

const ASSET_TYPES_CONFIG_KEY: &str = "ASSET_TYPES";

fn default_asset_types() -> Vec<(String, String)> {
    vec![
        ("COPILOT".to_string(), "Copilot".to_string()),
        ("WORKFLOW".to_string(), "Workflow Automation".to_string()),
        ("RAG_ASSISTANT".to_string(), "RAG Assistant".to_string()),
        (
            "AUTONOMOUS_AGENT".to_string(),
            "Autonomous Agent".to_string(),
        ),
        ("MODEL_SERVICE".to_string(), "Model Service".to_string()),
    ]
}

async fn load_asset_types_list(pool: &sqlx::PgPool) -> AppResult<Vec<(String, String)>> {
    let row: Option<(Value,)> =
        sqlx::query_as(r#"SELECT "valueJson" FROM "GovernanceConfig" WHERE key = $1"#)
            .bind(ASSET_TYPES_CONFIG_KEY)
            .fetch_optional(pool)
            .await?;
    if let Some((val,)) = row
        && let Some(items) = val.get("items").and_then(|v| v.as_array())
    {
        let parsed: Vec<(String, String)> = items
            .iter()
            .filter_map(|it| {
                let c = it.get("code")?.as_str()?.trim().to_string();
                let l = it.get("label")?.as_str()?.trim().to_string();
                if c.is_empty() || l.is_empty() {
                    None
                } else {
                    Some((c, l))
                }
            })
            .collect();
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    Ok(default_asset_types())
}

pub async fn list_asset_types(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;

    let items = load_asset_types_list(&state.pool).await?;
    let counts: Vec<(String, i64)> =
        sqlx::query_as(r#"SELECT "assetType"::text, COUNT(*) FROM "AIAsset" GROUP BY "assetType""#)
            .fetch_all(&state.pool)
            .await?;
    let count_map: std::collections::HashMap<String, i64> = counts.into_iter().collect();

    Ok(Json(json!({
        "assetTypes": items.into_iter().map(|(code, label)| json!({
            "code": code,
            "label": label,
            "assetCount": count_map.get(&code).copied().unwrap_or(0),
        })).collect::<Vec<_>>()
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetTypeBody {
    pub code: String,
    pub label: String,
}

fn normalize_asset_type_code(raw: &str) -> String {
    raw.trim()
        .to_uppercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>()
        .trim_matches('_')
        .to_string()
}

async fn save_asset_types_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    items: &[(String, String)],
    actor_id: &str,
    actor_email: &str,
    action: &str,
) -> AppResult<()> {
    let items_json: Vec<Value> = items
        .iter()
        .map(|(code, label)| json!({ "code": code, "label": label }))
        .collect();
    let val = json!({ "items": items_json });
    sqlx::query(
        r#"
        INSERT INTO "GovernanceConfig" (id, key, "valueJson", description, "updatedById", "updatedAt")
        VALUES ($1, $2, $3, 'Configurable AI Asset Types shown in the AI Asset Register', $4, NOW())
        ON CONFLICT (key) DO UPDATE SET "valueJson" = EXCLUDED."valueJson", "updatedById" = EXCLUDED."updatedById", "updatedAt" = NOW()
        "#,
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(ASSET_TYPES_CONFIG_KEY)
    .bind(&val)
    .bind(actor_id)
    .execute(&mut **tx)
    .await?;

    append_audit_in_tx(
        tx,
        AuditInput {
            actor_id: Some(actor_id.to_string()),
            actor_email: actor_email.to_string(),
            action: action.to_string(),
            entity_type: "GOVERNANCE_CONFIG".to_string(),
            entity_id: ASSET_TYPES_CONFIG_KEY.to_string(),
            before_state: None,
            after_state: Some(val),
        },
    )
    .await?;
    Ok(())
}

pub async fn create_asset_type(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<AssetTypeBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let code = normalize_asset_type_code(&body.code);
    let label = body.label.trim().to_string();
    if code.len() < 2 || label.len() < 2 {
        return Err(AppError::BadRequest(
            "Provide a valid code and label.".to_string(),
        ));
    }

    let mut current = load_asset_types_list(&state.pool).await?;
    if current.iter().any(|(c, _)| c == &code) {
        return Err(AppError::Conflict(format!(
            "Asset type \"{code}\" already exists."
        )));
    }
    current.push((code.clone(), label.clone()));

    let mut tx = state.pool.begin().await?;
    save_asset_types_in_tx(
        &mut tx,
        &current,
        &session.id,
        &session.email,
        "CREATE_ASSET_TYPE",
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "assetType": { "code": code, "label": label, "assetCount": 0 } })),
    )
        .into_response())
}

pub async fn patch_asset_type(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<AssetTypeBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let code = normalize_asset_type_code(&body.code);
    let label = body.label.trim().to_string();
    if code.is_empty() || label.len() < 2 {
        return Err(AppError::BadRequest(
            "Provide a valid code and label.".to_string(),
        ));
    }

    let mut current = load_asset_types_list(&state.pool).await?;
    let Some(entry) = current.iter_mut().find(|(c, _)| c == &code) else {
        return Err(AppError::NotFound(format!(
            "Asset type \"{code}\" not found."
        )));
    };
    entry.1 = label.clone();

    let mut tx = state.pool.begin().await?;
    save_asset_types_in_tx(
        &mut tx,
        &current,
        &session.id,
        &session.email,
        "UPDATE_ASSET_TYPE",
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "assetType": { "code": code, "label": label } })).into_response())
}

#[derive(Deserialize)]
pub struct DeleteAssetTypeQuery {
    pub code: Option<String>,
}

pub async fn delete_asset_type(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<DeleteAssetTypeQuery>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let code = normalize_asset_type_code(q.code.as_deref().unwrap_or(""));
    if code.is_empty() {
        return Err(AppError::BadRequest(
            "Asset type code is required.".to_string(),
        ));
    }

    let in_use: (i64,) =
        sqlx::query_as(r#"SELECT COUNT(*) FROM "AIAsset" WHERE "assetType"::text = $1"#)
            .bind(&code)
            .fetch_one(&state.pool)
            .await?;
    if in_use.0 > 0 {
        return Err(AppError::Conflict(format!(
            "Cannot remove \"{code}\" because {} AI asset(s) use it.",
            in_use.0
        )));
    }

    let current = load_asset_types_list(&state.pool).await?;
    if current.len() <= 1 {
        return Err(AppError::BadRequest(
            "At least one asset type must remain.".to_string(),
        ));
    }
    let next: Vec<(String, String)> = current.into_iter().filter(|(c, _)| c != &code).collect();

    let mut tx = state.pool.begin().await?;
    save_asset_types_in_tx(
        &mut tx,
        &next,
        &session.id,
        &session.email,
        "DELETE_ASSET_TYPE",
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn list_alerts(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;
    let is_admin = session.role == RoleCode::Admin;

    let rules: Vec<(String, String, String, String, bool, String, Option<String>)> = sqlx::query_as(
        r#"SELECT id, "eventType", label, description, "isEnabled", channel::text, "telegramChatId" FROM "AlertRule" ORDER BY "eventType" ASC"#,
    )
    .fetch_all(&state.pool)
    .await?;

    let deliveries: Vec<(String, String, String, String, String, String, bool, bool, DateTime<Utc>)> =
        sqlx::query_as(
            r#"
            SELECT id, "eventType", title, message, severity, channel::text, delivered, "isRead", "createdAt"
            FROM "AlertDelivery"
            ORDER BY "createdAt" DESC
            LIMIT 50
            "#,
        )
        .fetch_all(&state.pool)
        .await?;

    Ok(Json(json!({
        "rules": rules.into_iter().map(|r| json!({
            "id": r.0, "eventType": r.1, "label": r.2, "description": r.3,
            "isEnabled": r.4, "channel": r.5,
            "telegramChatId": if is_admin { r.6 } else { None::<String> }
        })).collect::<Vec<_>>(),
        "deliveries": deliveries.into_iter().map(|d| json!({
            "id": d.0, "eventType": d.1, "title": d.2, "message": d.3,
            "severity": d.4, "channel": d.5, "delivered": d.6, "isRead": d.7, "createdAt": d.8
        })).collect::<Vec<_>>(),
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchAlertBody {
    pub id: String,
    pub is_enabled: Option<bool>,
    pub channel: Option<String>,
    pub webhook_url: Option<String>,
    pub telegram_chat_id: Option<String>,
    pub current_password: Option<String>,
    pub code: Option<String>,
}

pub async fn patch_alert_rule(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<PatchAlertBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let target_changed = body.webhook_url.is_some() || body.telegram_chat_id.is_some();
    if target_changed {
        require_step_up(
            &state.pool,
            &state.config,
            &state.rate_limiter,
            &session,
            body.current_password.as_deref(),
            body.code.as_deref(),
        )
        .await?;
    }

    let mut tx = state.pool.begin().await?;
    let before_row: Option<(String, bool, String, Option<String>)> = sqlx::query_as(
        r#"SELECT "eventType", "isEnabled", channel::text, "telegramChatId" FROM "AlertRule" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&body.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((event_type, prev_enabled, prev_channel, prev_chat)) = before_row else {
        return Err(AppError::NotFound("Alert rule not found.".to_string()));
    };

    if let Some(enabled) = body.is_enabled {
        sqlx::query(
            r#"UPDATE "AlertRule" SET "isEnabled" = $1, "updatedAt" = NOW() WHERE id = $2"#,
        )
        .bind(enabled)
        .bind(&body.id)
        .execute(&mut *tx)
        .await?;
    }
    let next_channel = body.channel.as_deref().and_then(AlertChannel::from_str_opt);
    if let Some(ch) = next_channel {
        sqlx::query(
            r#"UPDATE "AlertRule" SET channel = $1::"AlertChannel", "updatedAt" = NOW() WHERE id = $2"#,
        )
        .bind(ch.as_str())
        .bind(&body.id)
        .execute(&mut *tx)
        .await?;
    }
    let webhook_updated = body.webhook_url.is_some();
    if let Some(ref wh) = body.webhook_url {
        let enc = encrypt_secret(&state.config, wh);
        sqlx::query(
            r#"UPDATE "AlertRule" SET "webhookUrl" = $1, "updatedAt" = NOW() WHERE id = $2"#,
        )
        .bind(&enc)
        .bind(&body.id)
        .execute(&mut *tx)
        .await?;
    }
    if let Some(ref chat_id) = body.telegram_chat_id {
        sqlx::query(
            r#"UPDATE "AlertRule" SET "telegramChatId" = $1, "updatedAt" = NOW() WHERE id = $2"#,
        )
        .bind(chat_id.trim())
        .bind(&body.id)
        .execute(&mut *tx)
        .await?;
    }

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email.clone(),
            action: "ALERT_RULE_UPDATED".to_string(),
            entity_type: "ALERT_RULE".to_string(),
            entity_id: body.id.clone(),
            before_state: Some(json!({
                "eventType": event_type,
                "isEnabled": prev_enabled,
                "channel": prev_channel,
                "telegramChatId": prev_chat,
            })),
            after_state: Some(json!({
                "eventType": event_type,
                "isEnabled": body.is_enabled.unwrap_or(prev_enabled),
                "channel": next_channel.map(|c| c.as_str().to_string()).unwrap_or(prev_channel),
                "telegramChatId": body.telegram_chat_id.as_deref().map(str::trim).map(ToString::to_string).or(prev_chat),
                "webhookUpdated": webhook_updated,
            })),
        },
    )
    .await?;
    tx.commit().await?;

    if target_changed {
        let _ = dispatch_alert(
            &state.pool,
            &state.config,
            DispatchAlertInput {
                event_type: "ALERT_TARGET_UPDATED".to_string(),
                title: format!("Alert target modified for {event_type}"),
                message: format!(
                    "Administrator {} updated webhook or Telegram target for alert rule {event_type}.",
                    session.email
                ),
                severity: "HIGH".to_string(),
                entity_type: Some("ALERT_RULE".to_string()),
                entity_id: Some(body.id),
            },
        )
        .await;
    }

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn run_alerts_digest(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let (appetite_breaches, overdue_actions, overdue_appraisals) =
        run_governance_digest_alerts(&state.pool, &state.config).await?;

    Ok(Json(json!({
        "ok": true,
        "digest": {
            "appetiteBreaches": appetite_breaches,
            "overdueActions": overdue_actions,
            "overdueAppraisals": overdue_appraisals,
        }
    }))
    .into_response())
}

pub async fn list_audit_logs(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AuditRead),
    )
    .await?;

    let checkpoint = state
        .config
        .audit_checkpoint_at
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc));

    let verification = verify_audit_log_chain(&state.pool, checkpoint).await?;

    let entries: Vec<(
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
            SELECT id, "actorEmail", action, "entityType", "entityId", "entryHash", "createdAt"
            FROM "AuditLogEntry"
            ORDER BY "createdAt" DESC
            LIMIT 200
            "#,
    )
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(json!({
        "verification": verification,
        "entries": entries.into_iter().map(|e| json!({
            "id": e.0, "actorEmail": e.1, "action": e.2,
            "entityType": e.3, "entityId": e.4, "entryHash": e.5, "createdAt": e.6
        })).collect::<Vec<_>>()
    }))
    .into_response())
}

pub async fn get_ai_config(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let cfg = get_stored_ai_config(&state.pool, &state.config).await;
    Ok(Json(json!({ "config": mask_ai_config(&cfg) })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchAiConfigBody {
    #[serde(flatten)]
    pub config: AiProviderConfig,
    pub current_password: Option<String>,
    pub code: Option<String>,
}

pub async fn patch_ai_config(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(wrapper): Json<PatchAiConfigBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    require_step_up(
        &state.pool,
        &state.config,
        &state.rate_limiter,
        &session,
        wrapper.current_password.as_deref(),
        wrapper.code.as_deref(),
    )
    .await?;

    let mut body = wrapper.config;

    if body.provider == AiProviderType::CustomOpenai {
        if body.base_url.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Base URL is required for Custom OpenAI-Compatible providers.".to_string(),
            ));
        }
        validate_safe_outbound_url(&body.base_url, state.config.allow_private_outbound)
            .await
            .map_err(AppError::BadRequest)?;
    }

    let existing = get_stored_ai_config(&state.pool, &state.config).await;
    let key_rotated = !body.api_key.trim().is_empty();
    if !key_rotated {
        body.api_key = existing.api_key.clone();
    }
    body.api_key = encrypt_secret(&state.config, &body.api_key);
    let val_json = serde_json::to_value(&body).unwrap_or_default();

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO "GovernanceConfig" (id, key, "valueJson", description, "updatedById", "updatedAt")
        VALUES ($1, $2, $3, 'BYO-AI Insights provider configuration', $4, NOW())
        ON CONFLICT (key) DO UPDATE SET "valueJson" = EXCLUDED."valueJson", "updatedById" = EXCLUDED."updatedById", "updatedAt" = NOW()
        "#,
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(AI_PROVIDER_CONFIG_KEY)
    .bind(&val_json)
    .bind(&session.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email.clone(),
            action: "AI_CONFIG_UPDATED".to_string(),
            entity_type: "AI_CONFIG".to_string(),
            entity_id: AI_PROVIDER_CONFIG_KEY.to_string(),
            before_state: Some(json!({
                "provider": existing.provider,
                "model": existing.model,
                "baseUrl": existing.base_url,
            })),
            after_state: Some(json!({
                "provider": body.provider,
                "model": body.model,
                "baseUrl": body.base_url,
                "apiKeyRotated": key_rotated,
            })),
        },
    )
    .await?;
    tx.commit().await?;

    let _ = dispatch_alert(
        &state.pool,
        &state.config,
        DispatchAlertInput {
            event_type: "AI_CONFIG_UPDATED".to_string(),
            title: "BYO-AI provider configuration updated".to_string(),
            message: format!(
                "Administrator {} updated the AI Insights provider configuration (model: {}).",
                session.email, body.model
            ),
            severity: "HIGH".to_string(),
            entity_type: Some("AI_CONFIG".to_string()),
            entity_id: Some(AI_PROVIDER_CONFIG_KEY.to_string()),
        },
    )
    .await;

    Ok(Json(json!({ "ok": true })).into_response())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsightScope {
    Executive,
    Risk,
    Portfolio,
}

impl InsightScope {
    fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_uppercase().as_str() {
            "EXECUTIVE" => Some(Self::Executive),
            "RISK" => Some(Self::Risk),
            "PORTFOLIO" => Some(Self::Portfolio),
            _ => None,
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::Executive => "EXECUTIVE",
            Self::Risk => "RISK",
            Self::Portfolio => "PORTFOLIO",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AiInsightsBody {
    pub scope: Option<String>,
}

pub async fn post_ai_insights(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<AiInsightsBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;

    let scope = match body.scope {
        Some(ref s) => InsightScope::from_str_opt(s).ok_or_else(|| {
            AppError::BadRequest(
                "Invalid scope. Must be EXECUTIVE, RISK, or PORTFOLIO.".to_string(),
            )
        })?,
        None => InsightScope::Executive,
    };

    let user_rl = state.feature_rate_limiter.check(
        &format!("ai-insights-user:{}", session.id),
        10,
        60 * 60 * 1000,
    );
    if !user_rl.allowed {
        return Err(AppError::RateLimited {
            message: format!(
                "AI insights rate limit exceeded. Try again in {}s.",
                user_rl.retry_after_seconds
            ),
            retry_after_seconds: user_rl.retry_after_seconds,
        });
    }

    let org_rl = state
        .feature_rate_limiter
        .check("ai-insights-org", 200, 24 * 60 * 60 * 1000);
    if !org_rl.allowed {
        return Err(AppError::RateLimited {
            message: format!(
                "Organisation daily AI insights limit reached. Try again in {}s.",
                org_rl.retry_after_seconds
            ),
            retry_after_seconds: org_rl.retry_after_seconds,
        });
    }

    let is_owner = session.role == RoleCode::AssetOwner;
    let asset_count: (i64,) = if is_owner {
        sqlx::query_as(
            r#"SELECT COUNT(*) FROM "AIAsset" a WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))"#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_one(&state.pool)
        .await?
    } else {
        sqlx::query_as(r#"SELECT COUNT(*) FROM "AIAsset""#)
            .fetch_one(&state.pool)
            .await?
    };
    let risk_breaches: (i64,) = if is_owner {
        sqlx::query_as(
            r#"SELECT COUNT(*) FROM "Risk" r JOIN "AIAsset" a ON a.id = r."assetId" WHERE r.status::text <> 'CLOSED' AND (r."residualLikelihood" * r."residualImpact") > 12 AND (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))"#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_one(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"SELECT COUNT(*) FROM "Risk" WHERE status::text <> 'CLOSED' AND ("residualLikelihood" * "residualImpact") > 12"#,
        )
        .fetch_one(&state.pool)
        .await?
    };

    let scope_str = scope.as_str();
    let system_prompt = "You are Aegis AI Governance Advisor. Provide concise, evidence-based governance insights aligned with FRAME and AAEF.";
    let user_prompt = format!(
        "Summarize governance posture for scope {scope_str}: {} total AI assets, {} open risks above appetite.",
        asset_count.0, risk_breaches.0
    );

    let (text, provider, model) = generate_ai_completion(
        &state.pool,
        &state.config,
        system_prompt,
        &user_prompt,
        None,
    )
    .await
    .map_err(AppError::BadRequest)?;

    write_audit_log(
        &state.pool,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "AI_INSIGHT_GENERATED".to_string(),
            entity_type: "AI_INSIGHT".to_string(),
            entity_id: scope_str.to_string(),
            before_state: None,
            after_state: Some(json!({
                "scope": scope_str,
                "provider": provider,
                "model": model,
            })),
        },
    )
    .await?;

    Ok(Json(json!({
        "insight": text,
        "provider": provider,
        "model": model,
    }))
    .into_response())
}
