use axum::{
    Json,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;

use crate::{
    audit::{AuditInput, append_audit_in_tx},
    auth::{session::require_api_session, telemetry_key::authenticate_telemetry_or_session},
    error::{AppError, AppResult},
    governance::{
        alerts::{DispatchAlertInput, dispatch_alert},
        shadow_ai::normalize_discovery_payload,
    },
    models::DiscoveryStatus,
    rbac::Permission,
    state::AppState,
};

pub async fn list_discoveries(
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

    let rows: Vec<(
        String,
        String,
        String,
        String,
        String,
        String,
        i32,
        f64,
        i32,
        String,
        Option<String>,
        DateTime<Utc>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT id, domain, "providerName", category, source::text, "businessUnit",
               "requestCount", "bytesUploaded", "uniqueUsers", status::text, notes,
               "firstSeenAt", "lastSeenAt"
        FROM "ShadowAiCandidate"
        ORDER BY "lastSeenAt" DESC
        "#,
    )
    .fetch_all(&state.pool)
    .await?;

    let candidates: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "domain": r.1,
                "providerName": r.2,
                "category": r.3,
                "source": r.4,
                "businessUnit": r.5,
                "requestCount": r.6,
                "bytesUploaded": r.7,
                "uniqueUsers": r.8,
                "status": r.9,
                "notes": r.10,
                "firstSeenAt": r.11,
                "lastSeenAt": r.12,
            })
        })
        .collect();

    Ok(Json(json!({ "candidates": candidates })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchDiscoveryBody {
    pub id: String,
    pub status: String,
    pub notes: Option<String>,
}

pub async fn patch_discovery(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<PatchDiscoveryBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::ShadowAiTriage),
    )
    .await?;

    let status = DiscoveryStatus::from_str_opt(&body.status)
        .ok_or_else(|| AppError::BadRequest("Invalid discovery status.".to_string()))?;

    let mut tx = state.pool.begin().await?;
    let before: Option<(String, Option<String>)> = sqlx::query_as(
        r#"SELECT status::text, notes FROM "ShadowAiCandidate" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&body.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((prev_status, prev_notes)) = before else {
        return Err(AppError::NotFound(
            "Shadow AI candidate not found.".to_string(),
        ));
    };

    sqlx::query(
        r#"
        UPDATE "ShadowAiCandidate"
        SET status = $1::"DiscoveryStatus", notes = COALESCE($2, notes), "updatedAt" = NOW()
        WHERE id = $3
        "#,
    )
    .bind(status.as_str())
    .bind(&body.notes)
    .bind(&body.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "DISCOVERY_UPDATED".to_string(),
            entity_type: "SHADOW_AI".to_string(),
            entity_id: body.id,
            before_state: Some(json!({ "status": prev_status, "notes": prev_notes })),
            after_state: Some(
                json!({ "status": status.as_str(), "notes": body.notes.or(prev_notes) }),
            ),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn ingest_discovery(
    State(state): State<AppState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    jar: CookieJar,
    headers: HeaderMap,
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
        None,
        "discovery:ingest",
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

    let raw_count = if let Some(arr) = raw_body.as_array() {
        arr.len()
    } else if let Some(events) = raw_body.get("events").and_then(|v| v.as_array()) {
        events.len()
    } else {
        1
    };
    if raw_count > 500 {
        return Err(AppError::BadRequest(
            "Discovery ingest is limited to 500 events per request.".to_string(),
        ));
    }

    let events = normalize_discovery_payload(&raw_body);
    if events.is_empty() {
        return Err(AppError::BadRequest(
            "No valid Shadow AI discovery events found.".to_string(),
        ));
    }

    let mut ingested = 0usize;
    for ev in events {
        sqlx::query(
            r#"
            INSERT INTO "ShadowAiCandidate"
              (id, domain, "providerName", category, source, "businessUnit",
               "requestCount", "bytesUploaded", "uniqueUsers", status, "firstSeenAt", "lastSeenAt", "createdAt", "updatedAt")
            VALUES ($1, $2, $3, $4, $5::"DiscoverySource", $6, $7, $8, $9, 'DETECTED', NOW(), NOW(), NOW(), NOW())
            ON CONFLICT (domain, "businessUnit", source) DO UPDATE SET
              "requestCount" = "ShadowAiCandidate"."requestCount" + EXCLUDED."requestCount",
              "bytesUploaded" = "ShadowAiCandidate"."bytesUploaded" + EXCLUDED."bytesUploaded",
              "uniqueUsers" = GREATEST("ShadowAiCandidate"."uniqueUsers", EXCLUDED."uniqueUsers"),
              "lastSeenAt" = NOW(),
              "updatedAt" = NOW()
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&ev.domain)
        .bind(&ev.provider_name)
        .bind(&ev.category)
        .bind(ev.source.as_str())
        .bind(&ev.business_unit)
        .bind(ev.request_count)
        .bind(ev.bytes_uploaded)
        .bind(ev.unique_users)
        .execute(&state.pool)
        .await?;

        if ev.is_known_ai {
            let _ = dispatch_alert(
                &state.pool,
                &state.config,
                DispatchAlertInput {
                    event_type: "SHADOW_AI_DETECTED".to_string(),
                    title: format!("Shadow AI Detected: {}", ev.provider_name),
                    message: format!(
                        "{} ({}) detected via {} in {} ({} requests, {} users).",
                        ev.provider_name,
                        ev.domain,
                        ev.source,
                        ev.business_unit,
                        ev.request_count,
                        ev.unique_users
                    ),
                    severity: "WARNING".to_string(),
                    entity_type: Some("SHADOW_AI".to_string()),
                    entity_id: Some(ev.domain),
                },
            )
            .await;
        }
        ingested += 1;
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({ "ok": true, "ingested": ingested })),
    )
        .into_response())
}
