use axum::{
    Json,
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;

use crate::{
    audit::{AuditInput, append_audit_in_tx},
    auth::{
        session::require_api_session,
        step_up::require_step_up,
        telemetry_key::{
            ALL_TELEMETRY_SCOPES, DEFAULT_TELEMETRY_SCOPES, authenticate_telemetry_or_session,
            hash_telemetry_token, is_asset_allowed_for_key,
        },
    },
    error::{AppError, AppResult},
    governance::{
        alerts::{DispatchAlertInput, dispatch_alert},
        breach_service::{RecordBoundaryBreachParams, record_boundary_breach},
        budget_and_gate::check_quarterly_budget_and_alert,
        mcp_a2a::{A2aPeerPolicyRule, McpPolicyRule, evaluate_a2a_call, evaluate_mcp_call},
        pydantic_telemetry::{get_current_quarter, normalize_pydantic_telemetry},
    },
    models::{Currency, ProtocolType, RuntimeGateStatus, Severity},
    rbac::Permission,
    state::AppState,
};

pub async fn list_telemetry_keys(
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

    let rows: Vec<(
        String,
        String,
        String,
        bool,
        Vec<String>,
        Vec<String>,
        Option<DateTime<Utc>>,
        Option<f64>,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT id, name, "keyPrefix", "isActive", "allowedAssetCodes", "scopes",
               "expiresAt", "maxBenefitAmount", "lastUsedAt", "createdAt"
        FROM "TelemetryApiKey"
        ORDER BY "createdAt" DESC
        "#,
    )
    .fetch_all(&state.pool)
    .await?;

    let keys: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "name": r.1,
                "keyPrefix": r.2,
                "isActive": r.3,
                "allowedAssetCodes": r.4,
                "scopes": r.5,
                "expiresAt": r.6,
                "maxBenefitAmount": r.7,
                "lastUsedAt": r.8,
                "createdAt": r.9,
            })
        })
        .collect();

    Ok(Json(json!({ "keys": keys })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTelemetryKeyBody {
    pub name: String,
    pub allowed_asset_codes: Option<Vec<String>>,
    pub allow_all_assets: Option<bool>,
    pub scopes: Option<Vec<String>>,
    pub max_benefit_amount: Option<f64>,
    pub expires_in_days: Option<i64>,
    pub current_password: Option<String>,
    pub code: Option<String>,
}

pub async fn create_telemetry_key(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateTelemetryKeyBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AdminConfig),
    )
    .await?;

    let raw_allowed = body.allowed_asset_codes.ok_or_else(|| {
        AppError::BadRequest(
            "allowedAssetCodes must be a non-empty list of asset codes.".to_string(),
        )
    })?;
    let allowed: Vec<String> = raw_allowed
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if allowed.is_empty() {
        return Err(AppError::BadRequest(
            "allowedAssetCodes must be a non-empty list of asset codes.".to_string(),
        ));
    }
    let has_wildcard = allowed.iter().any(|c| c == "*");
    if has_wildcard && body.allow_all_assets != Some(true) {
        return Err(AppError::BadRequest(
            "Wildcard '*' in allowedAssetCodes requires allowAllAssets: true.".to_string(),
        ));
    }

    let scopes: Vec<String> = match body.scopes {
        Some(raw_scopes) => {
            let cleaned: Vec<String> = raw_scopes
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if cleaned.is_empty() {
                return Err(AppError::BadRequest(
                    "scopes must not be empty when specified.".to_string(),
                ));
            }
            for s in &cleaned {
                if !ALL_TELEMETRY_SCOPES.contains(&s.as_str()) {
                    return Err(AppError::BadRequest(format!(
                        "Invalid telemetry key scope \"{s}\"."
                    )));
                }
            }
            cleaned
        }
        None => DEFAULT_TELEMETRY_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };

    let privileged_key = has_wildcard
        || body.allow_all_assets == Some(true)
        || scopes.iter().any(|s| s == "discovery:ingest");
    if privileged_key {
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

    let mut rand_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    let raw_key = format!("aegis_{}", hex::encode(rand_bytes));
    let key_prefix = raw_key.chars().take(12).collect::<String>();
    let key_hash = hash_telemetry_token(&raw_key);
    let id = uuid::Uuid::new_v4().to_string();
    let expires_days = body.expires_in_days.unwrap_or(90);
    if !(1..=365).contains(&expires_days) {
        return Err(AppError::BadRequest(
            "expiresInDays must be between 1 and 365.".to_string(),
        ));
    }
    let expires_at = Some(Utc::now() + chrono::Duration::days(expires_days));

    let key_name = body.name.trim().to_string();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO "TelemetryApiKey"
          (id, name, "keyPrefix", "keyHash", "isActive", "allowedAssetCodes", "scopes", "expiresAt", "maxBenefitAmount", "createdById", "createdAt")
        VALUES ($1, $2, $3, $4, true, $5, $6, $7, $8, $9, NOW())
        "#,
    )
    .bind(&id)
    .bind(&key_name)
    .bind(&key_prefix)
    .bind(&key_hash)
    .bind(&allowed)
    .bind(&scopes)
    .bind(expires_at)
    .bind(body.max_benefit_amount)
    .bind(&session.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email.clone(),
            action: "TELEMETRY_KEY_CREATED".to_string(),
            entity_type: "TELEMETRY_API_KEY".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(json!({
                "name": key_name,
                "keyPrefix": key_prefix,
                "allowedAssetCodes": allowed,
                "allowAllAssets": has_wildcard,
                "scopes": scopes,
            })),
        },
    )
    .await?;
    tx.commit().await?;

    if privileged_key {
        let _ = dispatch_alert(
            &state.pool,
            &state.config,
            DispatchAlertInput {
                event_type: "PRIVILEGED_TELEMETRY_KEY_CREATED".to_string(),
                title: format!("Privileged telemetry key created: {key_name}"),
                message: format!(
                    "Administrator {} created telemetry key \"{key_name}\" with allowAllAssets or discovery:ingest scope.",
                    session.email
                ),
                severity: "HIGH".to_string(),
                entity_type: Some("TELEMETRY_API_KEY".to_string()),
                entity_id: Some(id.clone()),
            },
        )
        .await;
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "key": {
                "id": id,
                "name": body.name,
                "keyPrefix": key_prefix,
                "rawKey": raw_key,
            }
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToggleKeyBody {
    pub id: String,
    pub is_active: bool,
}

pub async fn patch_telemetry_key(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<ToggleKeyBody>,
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
    let before: Option<(String, bool)> = sqlx::query_as(
        r#"SELECT name, "isActive" FROM "TelemetryApiKey" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&body.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((name, prev_active)) = before else {
        return Err(AppError::NotFound(
            "Telemetry API key not found.".to_string(),
        ));
    };

    sqlx::query(r#"UPDATE "TelemetryApiKey" SET "isActive" = $1 WHERE id = $2"#)
        .bind(body.is_active)
        .bind(&body.id)
        .execute(&mut *tx)
        .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "TELEMETRY_KEY_UPDATED".to_string(),
            entity_type: "TELEMETRY_API_KEY".to_string(),
            entity_id: body.id,
            before_state: Some(json!({ "name": name, "isActive": prev_active })),
            after_state: Some(json!({ "name": name, "isActive": body.is_active })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

#[derive(Deserialize)]
pub struct IdQuery {
    pub id: String,
}

pub async fn delete_telemetry_key(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<IdQuery>,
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
    let before: Option<(String, String)> = sqlx::query_as(
        r#"SELECT name, "keyPrefix" FROM "TelemetryApiKey" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&q.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((name, key_prefix)) = before else {
        return Err(AppError::NotFound(
            "Telemetry API key not found.".to_string(),
        ));
    };

    sqlx::query(r#"DELETE FROM "TelemetryApiKey" WHERE id = $1"#)
        .bind(&q.id)
        .execute(&mut *tx)
        .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "TELEMETRY_KEY_REVOKED".to_string(),
            entity_type: "TELEMETRY_API_KEY".to_string(),
            entity_id: q.id,
            before_state: Some(json!({ "name": name, "keyPrefix": key_prefix })),
            after_state: None,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryIngestBody {
    pub asset_code: String,
    pub event_type: String,
    pub severity: Option<String>,
    pub description: Option<String>,
    pub cost_amount: Option<f64>,
    pub currency: Option<String>,
    pub quarter: Option<String>,
    pub benefit_amount: Option<f64>,
}

pub async fn ingest_telemetry(
    State(state): State<AppState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(body): Json<TelemetryIngestBody>,
) -> AppResult<Response> {
    let session_token = crate::auth::session::extract_session_token(&jar);
    let auth = authenticate_telemetry_or_session(
        &state.pool,
        &state.config,
        &headers,
        peer.map(|c| c.0.0),
        session_token,
        Permission::AdminConfig,
        Some(&body.asset_code),
        "telemetry:ingest",
    )
    .await?;
    if let Some(ref kid) = auth.key_id {
        let rl = state
            .feature_rate_limiter
            .check(&format!("telemetry-key:{kid}"), 600, 60_000);
        if !rl.allowed {
            return Err(AppError::RateLimited {
                message: "Telemetry key rate limit exceeded.".to_string(),
                retry_after_seconds: rl.retry_after_seconds,
            });
        }
    }

    let asset: Option<(String, String, String, Option<String>, Option<f64>, String)> =
        sqlx::query_as(
            r#"
            SELECT id, "assetCode", "runtimeGateStatus"::text, "ownerId",
                   "quarterlyBudgetAmount", "quarterlyBudgetCurrency"::text
            FROM "AIAsset" WHERE "assetCode" = $1
            "#,
        )
        .bind(&body.asset_code)
        .fetch_optional(&state.pool)
        .await?;

    let Some((asset_id, asset_code, gate_str, owner_id, budget_amt, budget_cur_str)) = asset else {
        return Err(AppError::NotFound(format!(
            "AI asset \"{}\" not found.",
            body.asset_code
        )));
    };

    if let Some(ref key_id) = auth.key_id {
        let _ = sqlx::query(r#"UPDATE "TelemetryApiKey" SET "lastUsedAt" = NOW() WHERE id = $1"#)
            .bind(key_id)
            .execute(&state.pool)
            .await;
    }

    let quarter = body
        .quarter
        .unwrap_or_else(|| get_current_quarter(Utc::now()));
    let mut alerts_to_dispatch = Vec::new();
    let mut next_gate =
        RuntimeGateStatus::from_str_opt(&gate_str).unwrap_or(RuntimeGateStatus::Allow);

    let mut tx = state.pool.begin().await?;

    if let Some(cost) = body.cost_amount.filter(|&c| c > 0.0) {
        let cur = body
            .currency
            .as_deref()
            .and_then(Currency::from_str_opt)
            .unwrap_or(Currency::Usd);
        sqlx::query(
            r#"
            INSERT INTO "CostItem" (id, "assetId", category, description, amount, currency, quarter, "createdAt", "updatedAt")
            VALUES ($1, $2, 'INFERENCE_COMPUTE', 'Runtime telemetry inference cost', $3, $4::"Currency", $5, NOW(), NOW())
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&asset_id)
        .bind(cost)
        .bind(cur.as_str())
        .bind(&quarter)
        .execute(&mut *tx)
        .await?;

        let b_cur = Currency::from_str_opt(&budget_cur_str).unwrap_or(Currency::Sgd);
        let budget_check = check_quarterly_budget_and_alert(
            &mut tx,
            &asset_id,
            &asset_code,
            &quarter,
            budget_amt,
            b_cur,
        )
        .await?;
        if let Some(alert) = budget_check.alert_payload {
            alerts_to_dispatch.push(alert);
        }
    }

    if let Some(benefit) = body.benefit_amount.filter(|&b| b > 0.0) {
        if let Some(max_b) = auth.max_benefit_amount
            && benefit > max_b
        {
            return Err(AppError::Forbidden(format!(
                "Benefit amount {benefit} exceeds key limit {max_b}."
            )));
        }
        let cur = body
            .currency
            .as_deref()
            .and_then(Currency::from_str_opt)
            .unwrap_or(Currency::Usd);
        sqlx::query(
            r#"
            INSERT INTO "BenefitItem"
              (id, "assetId", category, description, "plannedAmount", "actualAmount", currency, quarter, confidence, "createdAt", "updatedAt")
            VALUES ($1, $2, 'PRODUCTIVITY_HOURS', 'Runtime telemetry measured benefit', $3, $3, $4::"Currency", $5, 'MEASURED', NOW(), NOW())
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&asset_id)
        .bind(benefit)
        .bind(cur.as_str())
        .bind(&quarter)
        .execute(&mut *tx)
        .await?;
    }

    let ev_upper = body.event_type.trim().to_uppercase();
    if ev_upper == "BOUNDARY_BREACH" || ev_upper == "GUARDRAIL_EVENT" {
        let sev = body
            .severity
            .as_deref()
            .and_then(Severity::from_str_opt)
            .unwrap_or(Severity::High);
        let res = record_boundary_breach(
            &mut tx,
            RecordBoundaryBreachParams {
                asset_id: asset_id.clone(),
                asset_code: asset_code.clone(),
                current_gate_status: next_gate,
                asset_owner_id: owner_id,
                authority_rule_id: None,
                occurred_at: Utc::now(),
                severity: sev,
                description: body
                    .description
                    .unwrap_or_else(|| format!("Telemetry {ev_upper} event")),
                remediation: None,
                reported_by_id: auth.actor_id.clone(),
                create_remediation_action: true,
                alert_title: None,
                alert_event_type: None,
            },
        )
        .await?;
        next_gate = res.next_gate;
        alerts_to_dispatch.push(res.alert_payload);
    }

    tx.commit().await?;

    for alert in alerts_to_dispatch {
        let _ = dispatch_alert(&state.pool, &state.config, alert).await;
    }

    Ok(Json(json!({
        "ok": true,
        "assetCode": asset_code,
        "gateStatus": next_gate.as_str(),
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PydanticQuery {
    pub asset_code: Option<String>,
}

pub async fn ingest_pydantic(
    State(state): State<AppState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    jar: CookieJar,
    headers: HeaderMap,
    Query(q): Query<PydanticQuery>,
    Json(raw_body): Json<Value>,
) -> AppResult<Response> {
    let session_token = crate::auth::session::extract_session_token(&jar);
    let auth = authenticate_telemetry_or_session(
        &state.pool,
        &state.config,
        &headers,
        peer.map(|c| c.0.0),
        session_token,
        Permission::AdminConfig,
        q.asset_code.as_deref(),
        "telemetry:pydantic",
    )
    .await?;
    if let Some(ref kid) = auth.key_id {
        let rl = state
            .feature_rate_limiter
            .check(&format!("telemetry-key:{kid}"), 600, 60_000);
        if !rl.allowed {
            return Err(AppError::RateLimited {
                message: "Telemetry key rate limit exceeded.".to_string(),
                retry_after_seconds: rl.retry_after_seconds,
            });
        }
    }

    let events = normalize_pydantic_telemetry(&raw_body, q.asset_code.as_deref());
    if events.is_empty() {
        return Err(AppError::BadRequest(
            "No valid PydanticAI or OTLP telemetry events found in payload.".to_string(),
        ));
    }

    let mut processed = 0usize;
    let mut breaches = 0usize;
    let mut alerts_to_dispatch = Vec::new();

    for ev in events {
        if !is_asset_allowed_for_key(&auth.allowed_asset_codes, &ev.asset_code) {
            return Err(AppError::Forbidden(format!(
                "Telemetry API key is not scoped for asset \"{}\".",
                ev.asset_code
            )));
        }

        let asset: Option<(String, String, String, Option<String>, Option<f64>, String)> =
            sqlx::query_as(
                r#"
                SELECT id, "assetCode", "runtimeGateStatus"::text, "ownerId",
                       "quarterlyBudgetAmount", "quarterlyBudgetCurrency"::text
                FROM "AIAsset" WHERE "assetCode" = $1
                "#,
            )
            .bind(&ev.asset_code)
            .fetch_optional(&state.pool)
            .await?;

        let Some((asset_id, asset_code, gate_str, owner_id, budget_amt, budget_cur_str)) = asset
        else {
            continue;
        };

        let mut tx = state.pool.begin().await?;
        if let Some(cost) = ev.cost_amount.filter(|&c| c > 0.0) {
            sqlx::query(
                r#"
                INSERT INTO "CostItem" (id, "assetId", category, description, amount, currency, quarter, "createdAt", "updatedAt")
                VALUES ($1, $2, 'INFERENCE_COMPUTE', $3, $4, $5::"Currency", $6, NOW(), NOW())
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&asset_id)
            .bind(format!("{} ({}) inference", ev.agent_name, ev.source))
            .bind(cost)
            .bind(ev.currency.as_str())
            .bind(&ev.quarter)
            .execute(&mut *tx)
            .await?;

            let b_cur = Currency::from_str_opt(&budget_cur_str).unwrap_or(Currency::Sgd);
            let b_check = check_quarterly_budget_and_alert(
                &mut tx,
                &asset_id,
                &asset_code,
                &ev.quarter,
                budget_amt,
                b_cur,
            )
            .await?;
            if let Some(alert) = b_check.alert_payload {
                alerts_to_dispatch.push(alert);
            }
        }

        if ev.status == "breach" {
            let cur_gate =
                RuntimeGateStatus::from_str_opt(&gate_str).unwrap_or(RuntimeGateStatus::Allow);
            let res = record_boundary_breach(
                &mut tx,
                RecordBoundaryBreachParams {
                    asset_id,
                    asset_code,
                    current_gate_status: cur_gate,
                    asset_owner_id: owner_id,
                    authority_rule_id: None,
                    occurred_at: Utc::now(),
                    severity: ev.breach_severity,
                    description: ev
                        .breach_reason
                        .unwrap_or_else(|| format!("{} reported telemetry breach", ev.agent_name)),
                    remediation: None,
                    reported_by_id: auth.actor_id.clone(),
                    create_remediation_action: true,
                    alert_title: None,
                    alert_event_type: None,
                },
            )
            .await?;
            alerts_to_dispatch.push(res.alert_payload);
            breaches += 1;
        }
        tx.commit().await?;
        processed += 1;
    }

    for alert in alerts_to_dispatch {
        let _ = dispatch_alert(&state.pool, &state.config, alert).await;
    }

    Ok(Json(json!({
        "ok": true,
        "processed": processed,
        "breaches": breaches,
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpA2aBody {
    pub protocol: String,
    pub asset_code: String,
    pub target_name: String,
    pub operation: String,
    pub hop_depth: Option<i32>,
    pub human_approved: Option<bool>,
    pub contains_pii: Option<bool>,
    pub trace_id: Option<String>,
    pub duration_ms: Option<i32>,
}

pub async fn ingest_mcp_a2a(
    State(state): State<AppState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(body): Json<McpA2aBody>,
) -> AppResult<Response> {
    let session_token = crate::auth::session::extract_session_token(&jar);
    let auth = authenticate_telemetry_or_session(
        &state.pool,
        &state.config,
        &headers,
        peer.map(|c| c.0.0),
        session_token,
        Permission::AdminConfig,
        Some(&body.asset_code),
        "telemetry:mcp_a2a",
    )
    .await?;
    if let Some(ref kid) = auth.key_id {
        let rl = state
            .feature_rate_limiter
            .check(&format!("telemetry-key:{kid}"), 600, 60_000);
        if !rl.allowed {
            return Err(AppError::RateLimited {
                message: "Telemetry key rate limit exceeded.".to_string(),
                retry_after_seconds: rl.retry_after_seconds,
            });
        }
    }

    let protocol = ProtocolType::from_str_opt(&body.protocol)
        .ok_or_else(|| AppError::BadRequest("protocol must be MCP or A2A.".to_string()))?;

    let asset: Option<(String, String, String, Option<String>)> = sqlx::query_as(
        r#"SELECT id, "assetCode", "runtimeGateStatus"::text, "ownerId" FROM "AIAsset" WHERE "assetCode" = $1"#,
    )
    .bind(&body.asset_code)
    .fetch_optional(&state.pool)
    .await?;

    let Some((asset_id, asset_code, gate_str, owner_id)) = asset else {
        return Err(AppError::NotFound("AI asset not found.".to_string()));
    };

    let eval = if protocol == ProtocolType::Mcp {
        let row: Option<(String, bool, Vec<String>, bool)> = sqlx::query_as(
            r#"
            SELECT "serverName", "isApproved", "allowedTools", "requiresHitl"
            FROM "McpServerPolicy"
            WHERE "assetId" = $1 AND "serverName" = $2
            "#,
        )
        .bind(&asset_id)
        .bind(&body.target_name)
        .fetch_optional(&state.pool)
        .await?;

        let rule = row.map(|r| McpPolicyRule {
            server_name: r.0,
            is_approved: r.1,
            allowed_tools: r.2,
            requires_hitl: r.3,
        });
        evaluate_mcp_call(
            rule.as_ref(),
            &body.target_name,
            &body.operation,
            body.human_approved.unwrap_or(false),
        )
    } else {
        let row: Option<(String, bool, Vec<String>, i32, bool)> = sqlx::query_as(
            r#"
            SELECT "targetName", "isApproved", "allowedSkills", "maxHopDepth", "allowPiiSharing"
            FROM "A2aPeerLink"
            WHERE "sourceAssetId" = $1 AND "targetName" = $2
            "#,
        )
        .bind(&asset_id)
        .bind(&body.target_name)
        .fetch_optional(&state.pool)
        .await?;

        let rule = row.map(|r| A2aPeerPolicyRule {
            target_name: r.0,
            is_approved: r.1,
            allowed_skills: r.2,
            max_hop_depth: r.3,
            allow_pii_sharing: r.4,
        });
        evaluate_a2a_call(
            rule.as_ref(),
            &body.target_name,
            &body.operation,
            body.hop_depth.unwrap_or(1),
            body.contains_pii.unwrap_or(false),
        )
    };

    sqlx::query(
        r#"
        INSERT INTO "ProtocolCallEvent"
          (id, protocol, "sourceAssetId", "targetName", operation, "hopDepth", "traceId", status, "durationMs", "violationReason", "createdAt")
        VALUES ($1, $2::"ProtocolType", $3, $4, $5, $6, $7, $8, $9, $10, NOW())
        "#,
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(protocol.as_str())
    .bind(&asset_id)
    .bind(&body.target_name)
    .bind(&body.operation)
    .bind(body.hop_depth.unwrap_or(1))
    .bind(&body.trace_id)
    .bind(if eval.allowed { "OK" } else { "BLOCKED" })
    .bind(body.duration_ms)
    .bind(&eval.reason)
    .execute(&state.pool)
    .await?;

    if !eval.allowed {
        let cur_gate =
            RuntimeGateStatus::from_str_opt(&gate_str).unwrap_or(RuntimeGateStatus::Allow);
        let mut tx = state.pool.begin().await?;
        let res = record_boundary_breach(
            &mut tx,
            RecordBoundaryBreachParams {
                asset_id,
                asset_code,
                current_gate_status: cur_gate,
                asset_owner_id: owner_id,
                authority_rule_id: None,
                occurred_at: Utc::now(),
                severity: Severity::High,
                description: eval
                    .reason
                    .clone()
                    .unwrap_or_else(|| "MCP/A2A policy violation".to_string()),
                remediation: None,
                reported_by_id: auth.actor_id,
                create_remediation_action: true,
                alert_title: None,
                alert_event_type: None,
            },
        )
        .await?;
        tx.commit().await?;
        let _ = dispatch_alert(&state.pool, &state.config, res.alert_payload).await;
    }

    Ok(Json(json!({
        "allowed": eval.allowed,
        "reason": eval.reason,
        "protocol": protocol.as_str(),
    }))
    .into_response())
}
