use axum::{
    Json,
    extract::{Multipart, Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;

use crate::{
    audit::{AuditInput, append_audit_in_tx},
    auth::session::require_api_session,
    error::{AppError, AppResult},
    governance::{
        alerts::{DispatchAlertInput, dispatch_alert},
        frame_scoring::evaluate_role_health,
        stage_gates::{StageGateReadinessInput, evaluate_stage_gate_readiness},
    },
    models::{
        AutonomyLevel, LifecycleStage, MappingCoverage, RoleCode, StageGateStatus,
        VendorReviewStatus,
    },
    rbac::{
        Permission, ensure_asset_read, ensure_asset_write, load_asset_scope,
        resolve_evidence_asset_id,
    },
    state::AppState,
};

pub async fn list_compliance(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;

    let fws: Vec<(String, String, String, String, String)> = sqlx::query_as(
        r#"SELECT id, code, name, version, description FROM "Framework" WHERE "isActive" = true ORDER BY code ASC"#,
    )
    .fetch_all(&state.pool)
    .await?;

    let reqs: Vec<(String, String, String, String, String)> = sqlx::query_as(
        r#"SELECT id, "frameworkId", code, title, description FROM "FrameworkRequirement" ORDER BY code ASC"#,
    )
    .fetch_all(&state.pool)
    .await?;

    let mappings: Vec<(
        String,
        String,
        String,
        String,
        Option<String>,
        String,
        String,
    )> = sqlx::query_as(
        r#"
            SELECT cm.id, cm."controlId", cm."requirementId", cm.coverage::text, cm.notes,
                   c."controlCode", c.title
            FROM "ControlMapping" cm
            JOIN "Control" c ON c.id = cm."controlId"
            "#,
    )
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(json!({
        "frameworks": fws.into_iter().map(|f| json!({
            "id": f.0, "code": f.1, "name": f.2, "version": f.3, "description": f.4
        })).collect::<Vec<_>>(),
        "requirements": reqs.into_iter().map(|r| json!({
            "id": r.0, "frameworkId": r.1, "code": r.2, "title": r.3, "description": r.4
        })).collect::<Vec<_>>(),
        "mappings": mappings.into_iter().map(|m| json!({
            "id": m.0, "controlId": m.1, "requirementId": m.2, "coverage": m.3,
            "notes": m.4, "controlCode": m.5, "controlTitle": m.6
        })).collect::<Vec<_>>(),
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateMappingBody {
    pub control_id: String,
    pub requirement_id: String,
    pub coverage: Option<String>,
    pub notes: Option<String>,
}

pub async fn create_mapping(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateMappingBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::ControlsTest),
    )
    .await?;

    let cov = body
        .coverage
        .as_deref()
        .and_then(MappingCoverage::from_str_opt)
        .unwrap_or(MappingCoverage::Full);

    let id = uuid::Uuid::new_v4().to_string();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO "ControlMapping" (id, "controlId", "requirementId", coverage, notes)
        VALUES ($1, $2, $3, $4::"MappingCoverage", $5)
        ON CONFLICT ("controlId", "requirementId") DO UPDATE SET coverage = EXCLUDED.coverage, notes = EXCLUDED.notes
        "#,
    )
    .bind(&id)
    .bind(&body.control_id)
    .bind(&body.requirement_id)
    .bind(cov.as_str())
    .bind(&body.notes)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "MAPPING_CREATED".to_string(),
            entity_type: "CONTROL_MAPPING".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(json!({
                "controlId": body.control_id,
                "requirementId": body.requirement_id,
                "coverage": cov.as_str(),
            })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(json!({ "ok": true, "id": id }))).into_response())
}

#[derive(Deserialize)]
pub struct IdQuery {
    pub id: String,
}

pub async fn delete_mapping(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<IdQuery>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::ControlsTest),
    )
    .await?;

    let mut tx = state.pool.begin().await?;
    let before: Option<(String, String, String)> = sqlx::query_as(
        r#"SELECT "controlId", "requirementId", coverage::text FROM "ControlMapping" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&q.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((control_id, requirement_id, coverage)) = before else {
        return Err(AppError::NotFound("Control mapping not found.".to_string()));
    };

    sqlx::query(r#"DELETE FROM "ControlMapping" WHERE id = $1"#)
        .bind(&q.id)
        .execute(&mut *tx)
        .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "MAPPING_DELETED".to_string(),
            entity_type: "CONTROL_MAPPING".to_string(),
            entity_id: q.id,
            before_state: Some(json!({
                "controlId": control_id,
                "requirementId": requirement_id,
                "coverage": coverage,
            })),
            after_state: None,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn list_gates(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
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
        String,
        bool,
        serde_json::Value,
        Option<String>,
        Option<String>,
        DateTime<Utc>,
        String,
        String,
    )> = if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
            r#"
            SELECT g.id, g."assetId", g."currentLifecycleStage"::text, g."targetLifecycleStage"::text,
                   g."currentAutonomyLevel"::text, g."targetAutonomyLevel"::text, g.status::text,
                   g."readinessPassed", g."readinessSnapshotJson", g.justification, g."decisionNotes",
                   g."createdAt", a."assetCode", a.name
            FROM "StageGateRequest" g
            JOIN "AIAsset" a ON a.id = g."assetId"
            WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
            ORDER BY g."createdAt" DESC
            "#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"
            SELECT g.id, g."assetId", g."currentLifecycleStage"::text, g."targetLifecycleStage"::text,
                   g."currentAutonomyLevel"::text, g."targetAutonomyLevel"::text, g.status::text,
                   g."readinessPassed", g."readinessSnapshotJson", g.justification, g."decisionNotes",
                   g."createdAt", a."assetCode", a.name
            FROM "StageGateRequest" g
            JOIN "AIAsset" a ON a.id = g."assetId"
            ORDER BY g."createdAt" DESC
            "#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let requests: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "assetId": r.1,
                "currentLifecycleStage": r.2,
                "targetLifecycleStage": r.3,
                "currentAutonomyLevel": r.4,
                "targetAutonomyLevel": r.5,
                "status": r.6,
                "readinessPassed": r.7,
                "readinessSnapshotJson": r.8,
                "justification": r.9,
                "decisionNotes": r.10,
                "createdAt": r.11,
                "asset": { "assetCode": r.12, "name": r.13 },
            })
        })
        .collect();

    Ok(Json(json!({ "requests": requests })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateGateBody {
    pub asset_id: String,
    pub target_lifecycle_stage: String,
    pub target_autonomy_level: String,
    pub justification: Option<String>,
}

pub async fn create_gate(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateGateBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsWrite),
    )
    .await?;

    let target_stage = LifecycleStage::from_str_opt(&body.target_lifecycle_stage)
        .ok_or_else(|| AppError::BadRequest("Invalid targetLifecycleStage.".to_string()))?;
    let target_aut = AutonomyLevel::from_str_opt(&body.target_autonomy_level)
        .ok_or_else(|| AppError::BadRequest("Invalid targetAutonomyLevel.".to_string()))?;

    let scope = load_asset_scope(&state.pool, &body.asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let asset: Option<(
        String,
        String,
        bool,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<DateTime<Utc>>,
        String,
        String,
    )> = sqlx::query_as(
        r#"
        SELECT id, "assetCode", "isAgent", "ownerId", "overseerId", "escalationPath",
               "rolesLastReviewedAt", "lifecycleStage"::text, "autonomyLevel"::text
        FROM "AIAsset" WHERE id = $1
        "#,
    )
    .bind(&scope.id)
    .fetch_optional(&state.pool)
    .await?;

    let Some((
        asset_id,
        asset_code,
        is_agent,
        owner_id,
        overseer_id,
        esc_path,
        roles_reviewed_at,
        cur_stage,
        cur_aut,
    )) = asset
    else {
        return Err(AppError::NotFound("Asset not found.".to_string()));
    };

    let role_health = evaluate_role_health(
        owner_id.as_deref(),
        overseer_id.as_deref(),
        esc_path.as_deref(),
        roles_reviewed_at,
        180,
        Utc::now(),
    );

    let auth_count: (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "AuthorityRule" WHERE "assetId" = $1 AND "isActive" = true"#,
    )
    .bind(&asset_id)
    .fetch_one(&state.pool)
    .await?;

    let frame_latest: Option<(f64,)> = sqlx::query_as(
        r#"SELECT "overallScore" FROM "FrameAssessment" WHERE "assetId" = $1 ORDER BY "assessedAt" DESC LIMIT 1"#,
    )
    .bind(&asset_id)
    .fetch_optional(&state.pool)
    .await?;

    let risk_breach_count: (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "Risk" WHERE "assetId" = $1 AND status::text <> 'CLOSED' AND ("residualLikelihood" * "residualImpact") > 12"#,
    )
    .bind(&asset_id)
    .fetch_one(&state.pool)
    .await?;

    let aaef_latest: Option<(String,)> = sqlx::query_as(
        r#"
        SELECT p.code::text
        FROM "AaefAppraisal" ap
        JOIN "PerformanceProfile" p ON p.id = COALESCE(ap."overrideProfileId", ap."assignedProfileId")
        WHERE ap."assetId" = $1 AND ap.status::text = 'COMPLETED'
        ORDER BY ap."completedAt" DESC NULLS LAST
        LIMIT 1
        "#,
    )
    .bind(&asset_id)
    .fetch_optional(&state.pool)
    .await?;

    let open_breaches: (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "BoundaryBreach" WHERE "assetId" = $1 AND status = 'OPEN'"#,
    )
    .bind(&asset_id)
    .fetch_one(&state.pool)
    .await?;

    let readiness = evaluate_stage_gate_readiness(&StageGateReadinessInput {
        target_lifecycle_stage: target_stage,
        target_autonomy_level: target_aut,
        is_agent,
        has_owner: owner_id.is_some(),
        has_overseer: overseer_id.is_some(),
        roles_lapsed: role_health.is_lapsed,
        authority_rule_count: auth_count.0 as usize,
        latest_frame_avg: frame_latest.map(|r| r.0),
        high_risk_breach_count: risk_breach_count.0 as usize,
        latest_aaef_profile_code: aaef_latest.map(|r| r.0),
        open_breach_count: open_breaches.0 as usize,
    });

    let id = uuid::Uuid::new_v4().to_string();
    let snapshot_json = serde_json::to_value(&readiness).unwrap_or_default();

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO "StageGateRequest"
          (id, "assetId", "requestedById", "currentLifecycleStage", "targetLifecycleStage",
           "currentAutonomyLevel", "targetAutonomyLevel", status, "readinessPassed",
           "readinessSnapshotJson", justification, "createdAt", "updatedAt")
        VALUES ($1, $2, $3, $4::"LifecycleStage", $5::"LifecycleStage",
                $6::"AutonomyLevel", $7::"AutonomyLevel", 'PENDING', $8, $9, $10, NOW(), NOW())
        "#,
    )
    .bind(&id)
    .bind(&asset_id)
    .bind(&session.id)
    .bind(&cur_stage)
    .bind(target_stage.as_str())
    .bind(&cur_aut)
    .bind(target_aut.as_str())
    .bind(readiness.passed)
    .bind(&snapshot_json)
    .bind(&body.justification)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "STAGE_GATE_CREATED".to_string(),
            entity_type: "STAGE_GATE".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(json!({
                "assetId": asset_id,
                "targetLifecycleStage": target_stage.as_str(),
                "targetAutonomyLevel": target_aut.as_str(),
                "readinessPassed": readiness.passed,
            })),
        },
    )
    .await?;
    tx.commit().await?;

    let _ = dispatch_alert(
        &state.pool,
        &state.config,
        DispatchAlertInput {
            event_type: "STAGE_GATE_PENDING".to_string(),
            title: format!("Stage-Gate Request for {asset_code}"),
            message: format!(
                "Requested promotion to {target_stage} / {target_aut} (readiness: {}).",
                if readiness.passed { "PASSED" } else { "GAPS" }
            ),
            severity: "INFO".to_string(),
            entity_type: Some("STAGE_GATE".to_string()),
            entity_id: Some(id.clone()),
        },
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "request": { "id": id, "readinessPassed": readiness.passed }, "readiness": readiness })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewGateBody {
    pub id: String,
    pub status: String,
    pub decision_notes: Option<String>,
}

pub async fn patch_gate(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<ReviewGateBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AaefSignoff),
    )
    .await?;

    let status = StageGateStatus::from_str_opt(&body.status)
        .ok_or_else(|| AppError::BadRequest("Invalid stage gate status.".to_string()))?;

    let row: Option<(String, String, String)> = sqlx::query_as(
        r#"SELECT "assetId", "targetLifecycleStage"::text, "targetAutonomyLevel"::text FROM "StageGateRequest" WHERE id = $1"#,
    )
    .bind(&body.id)
    .fetch_optional(&state.pool)
    .await?;

    let Some((asset_id, target_stage, target_aut)) = row else {
        return Err(AppError::NotFound(
            "Stage-gate request not found.".to_string(),
        ));
    };
    let scope = load_asset_scope(&state.pool, &asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let mut tx = state.pool.begin().await?;
    let prev_row: Option<(String,)> =
        sqlx::query_as(r#"SELECT status::text FROM "StageGateRequest" WHERE id = $1 FOR UPDATE"#)
            .bind(&body.id)
            .fetch_optional(&mut *tx)
            .await?;
    let prev_status = prev_row.map(|r| r.0);

    sqlx::query(
        r#"
        UPDATE "StageGateRequest"
        SET status = $1::"StageGateStatus", "reviewedById" = $2, "decisionNotes" = $3,
            "reviewedAt" = NOW(), "updatedAt" = NOW()
        WHERE id = $4
        "#,
    )
    .bind(status.as_str())
    .bind(&session.id)
    .bind(&body.decision_notes)
    .bind(&body.id)
    .execute(&mut *tx)
    .await?;

    if status == StageGateStatus::Approved {
        sqlx::query(
            r#"
            UPDATE "AIAsset"
            SET "lifecycleStage" = $1::"LifecycleStage",
                "autonomyLevel" = $2::"AutonomyLevel",
                "updatedAt" = NOW()
            WHERE id = $3
            "#,
        )
        .bind(&target_stage)
        .bind(&target_aut)
        .bind(&asset_id)
        .execute(&mut *tx)
        .await?;
    }

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "STAGE_GATE_REVIEWED".to_string(),
            entity_type: "STAGE_GATE".to_string(),
            entity_id: body.id,
            before_state: prev_status.map(|s| json!({ "status": s })),
            after_state: Some(
                json!({ "status": status.as_str(), "decisionNotes": body.decision_notes }),
            ),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn list_vendors(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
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
        Option<String>,
        String,
        bool,
        String,
        Option<String>,
        String,
        String,
    )> = if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
            r#"
            SELECT v.id, v."assetId", v."vendorName", v."modelName", v."dataResidency",
                   v."zeroDataRetention", v.status::text, v.notes, a."assetCode", a.name
            FROM "VendorAssessment" v
            JOIN "AIAsset" a ON a.id = v."assetId"
            WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
            ORDER BY v."updatedAt" DESC
            "#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"
            SELECT v.id, v."assetId", v."vendorName", v."modelName", v."dataResidency",
                   v."zeroDataRetention", v.status::text, v.notes, a."assetCode", a.name
            FROM "VendorAssessment" v
            JOIN "AIAsset" a ON a.id = v."assetId"
            ORDER BY v."updatedAt" DESC
            "#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let vendors: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "assetId": r.1,
                "vendorName": r.2,
                "modelName": r.3,
                "dataResidency": r.4,
                "zeroDataRetention": r.5,
                "status": r.6,
                "notes": r.7,
                "asset": { "assetCode": r.8, "name": r.9 },
            })
        })
        .collect();

    Ok(Json(json!({ "vendors": vendors })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertVendorBody {
    pub asset_id: String,
    pub vendor_name: String,
    pub model_name: Option<String>,
    pub model_card_url: Option<String>,
    pub data_residency: String,
    pub zero_data_retention: Option<bool>,
    pub sub_processors: Option<String>,
    pub exit_plan_summary: Option<String>,
    pub status: Option<String>,
    pub notes: Option<String>,
}

pub async fn upsert_vendor(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<UpsertVendorBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsWrite),
    )
    .await?;

    let scope = load_asset_scope(&state.pool, &body.asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let status = body
        .status
        .as_deref()
        .and_then(VendorReviewStatus::from_str_opt)
        .unwrap_or(VendorReviewStatus::Pending);

    let id = uuid::Uuid::new_v4().to_string();
    let vendor_name = body.vendor_name.trim().to_string();
    let mut tx = state.pool.begin().await?;
    let before: Option<(String, String)> = sqlx::query_as(
        r#"SELECT "vendorName", status::text FROM "VendorAssessment" WHERE "assetId" = $1 FOR UPDATE"#,
    )
    .bind(&scope.id)
    .fetch_optional(&mut *tx)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO "VendorAssessment"
          (id, "assetId", "vendorName", "modelName", "modelCardUrl", "dataResidency",
           "zeroDataRetention", "subProcessors", "exitPlanSummary", status, notes,
           "reviewerId", "lastReviewedAt", "createdAt", "updatedAt")
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::"VendorReviewStatus", $11, $12, NOW(), NOW(), NOW())
        ON CONFLICT ("assetId") DO UPDATE SET
          "vendorName" = EXCLUDED."vendorName",
          "modelName" = EXCLUDED."modelName",
          "dataResidency" = EXCLUDED."dataResidency",
          "zeroDataRetention" = EXCLUDED."zeroDataRetention",
          status = EXCLUDED.status,
          notes = EXCLUDED.notes,
          "reviewerId" = EXCLUDED."reviewerId",
          "lastReviewedAt" = NOW(),
          "updatedAt" = NOW()
        "#,
    )
    .bind(&id)
    .bind(&scope.id)
    .bind(&vendor_name)
    .bind(&body.model_name)
    .bind(&body.model_card_url)
    .bind(body.data_residency.trim())
    .bind(body.zero_data_retention.unwrap_or(false))
    .bind(&body.sub_processors)
    .bind(&body.exit_plan_summary)
    .bind(status.as_str())
    .bind(&body.notes)
    .bind(&session.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "VENDOR_UPSERTED".to_string(),
            entity_type: "VENDOR_ASSESSMENT".to_string(),
            entity_id: scope.id,
            before_state: before.map(|(v, s)| json!({ "vendorName": v, "status": s })),
            after_state: Some(json!({ "vendorName": vendor_name, "status": status.as_str() })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(json!({ "ok": true }))).into_response())
}

pub async fn list_evidence(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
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
        Option<String>,
        Option<String>,
        Option<i32>,
        String,
        String,
        DateTime<Utc>,
    )> = if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
                r#"
                SELECT e.id, e.title, e.type::text, e.url, e."originalFilename", e."fileSize", e."entityType", e."entityId", e."createdAt"
                FROM "Evidence" e
                JOIN "AIAsset" a ON a.id = e."assetId"
                WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
                ORDER BY e."createdAt" DESC
                LIMIT 200
                "#,
            )
            .bind(&session.id)
            .bind(&session.business_unit_id)
            .fetch_all(&state.pool)
            .await?
    } else {
        sqlx::query_as(
                r#"
                SELECT id, title, type::text, url, "originalFilename", "fileSize", "entityType", "entityId", "createdAt"
                FROM "Evidence"
                ORDER BY "createdAt" DESC
                LIMIT 200
                "#,
            )
            .fetch_all(&state.pool)
            .await?
    };

    let items: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "title": r.1,
                "type": r.2,
                "url": r.3,
                "originalFilename": r.4,
                "fileSize": r.5,
                "entityType": r.6,
                "entityId": r.7,
                "createdAt": r.8,
            })
        })
        .collect();

    Ok(Json(json!({ "evidence": items })).into_response())
}

pub async fn upload_evidence(
    State(state): State<AppState>,
    jar: CookieJar,
    mut multipart: Multipart,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::EvidenceWrite),
    )
    .await?;

    let mut title = String::new();
    let mut entity_type = "AI_ASSET".to_string();
    let mut entity_id = "PORTFOLIO".to_string();
    let mut link_url: Option<String> = None;
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut orig_name: Option<String> = None;
    let mut mime_type: Option<String> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(e.to_string()))?
    {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "title" => title = field.text().await.unwrap_or_default(),
            "entityType" => {
                entity_type = field
                    .text()
                    .await
                    .unwrap_or_else(|_| "AI_ASSET".to_string())
            }
            "entityId" => {
                entity_id = field
                    .text()
                    .await
                    .unwrap_or_else(|_| "PORTFOLIO".to_string())
            }
            "url" => {
                let t = field.text().await.unwrap_or_default();
                if !t.trim().is_empty() {
                    link_url = Some(t);
                }
            }
            "file" => {
                orig_name = field.file_name().map(ToString::to_string);
                mime_type = field.content_type().map(ToString::to_string);
                let data = field
                    .bytes()
                    .await
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
                if !data.is_empty() {
                    file_bytes = Some(data.to_vec());
                }
            }
            _ => {}
        }
    }

    if title.trim().is_empty() {
        title = orig_name
            .clone()
            .unwrap_or_else(|| "Evidence Item".to_string());
    }

    let normalized_entity_type = entity_type.trim().to_uppercase();
    let resolved_asset_id =
        resolve_evidence_asset_id(&state.pool, &normalized_entity_type, &entity_id).await?;
    if let Some(ref asset_id) = resolved_asset_id {
        let scope = load_asset_scope(&state.pool, asset_id).await?;
        ensure_asset_write(&session, &scope)?;
    } else if session.role == RoleCode::AssetOwner {
        return Err(AppError::Forbidden(
            "Insufficient permissions for portfolio-level evidence.".to_string(),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let mut tx = state.pool.begin().await?;
    if let Some(bytes) = file_bytes {
        tokio::fs::create_dir_all(&state.config.upload_dir)
            .await
            .map_err(|e| AppError::Internal(e.into()))?;
        let safe_name = orig_name
            .as_deref()
            .unwrap_or("upload.bin")
            .replace(['/', '\\'], "_");
        let stored_name = format!("{id}_{safe_name}");
        let full_path = std::path::Path::new(&state.config.upload_dir).join(&stored_name);
        tokio::fs::write(&full_path, &bytes)
            .await
            .map_err(|e| AppError::Internal(e.into()))?;

        sqlx::query(
            r#"
            INSERT INTO "Evidence"
              (id, title, type, "filePath", "originalFilename", "mimeType", "fileSize",
               "entityType", "entityId", "assetId", "uploadedById", "createdAt")
            VALUES ($1, $2, 'FILE', $3, $4, $5, $6, $7, $8, $9, $10, NOW())
            "#,
        )
        .bind(&id)
        .bind(title.trim())
        .bind(&stored_name)
        .bind(&orig_name)
        .bind(&mime_type)
        .bind(bytes.len() as i32)
        .bind(&normalized_entity_type)
        .bind(&entity_id)
        .bind(&resolved_asset_id)
        .bind(&session.id)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            r#"
            INSERT INTO "Evidence"
              (id, title, type, url, "entityType", "entityId", "assetId", "uploadedById", "createdAt")
            VALUES ($1, $2, 'LINK', $3, $4, $5, $6, $7, NOW())
            "#,
        )
        .bind(&id)
        .bind(title.trim())
        .bind(&link_url)
        .bind(&normalized_entity_type)
        .bind(&entity_id)
        .bind(&resolved_asset_id)
        .bind(&session.id)
        .execute(&mut *tx)
        .await?;
    }

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "EVIDENCE_UPLOADED".to_string(),
            entity_type: normalized_entity_type,
            entity_id,
            before_state: None,
            after_state: Some(json!({ "id": id, "title": title })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(json!({ "ok": true, "id": id }))).into_response())
}

pub async fn delete_evidence(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<IdQuery>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::EvidenceWrite),
    )
    .await?;

    let existing: Option<(Option<String>, String, String)> = sqlx::query_as(
        r#"SELECT "assetId", "entityType", "entityId" FROM "Evidence" WHERE id = $1"#,
    )
    .bind(&q.id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((stored_asset_id, entity_type, entity_id)) = existing else {
        return Err(AppError::NotFound("Evidence item not found.".to_string()));
    };
    let asset_id = match stored_asset_id {
        Some(id) => Some(id),
        None => resolve_evidence_asset_id(&state.pool, &entity_type, &entity_id)
            .await
            .ok()
            .flatten(),
    };
    if let Some(ref aid) = asset_id {
        let scope = load_asset_scope(&state.pool, aid).await?;
        ensure_asset_write(&session, &scope)?;
    } else if session.role == RoleCode::AssetOwner {
        return Err(AppError::Forbidden(
            "Insufficient permissions for this evidence item.".to_string(),
        ));
    }

    let mut tx = state.pool.begin().await?;
    let before: Option<(String, String)> =
        sqlx::query_as(r#"SELECT title, type::text FROM "Evidence" WHERE id = $1 FOR UPDATE"#)
            .bind(&q.id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((ev_title, ev_type)) = before else {
        return Err(AppError::NotFound("Evidence item not found.".to_string()));
    };

    sqlx::query(r#"DELETE FROM "Evidence" WHERE id = $1"#)
        .bind(&q.id)
        .execute(&mut *tx)
        .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "EVIDENCE_DELETED".to_string(),
            entity_type: "EVIDENCE".to_string(),
            entity_id: q.id,
            before_state: Some(json!({ "title": ev_title, "type": ev_type, "entityType": entity_type, "entityId": entity_id })),
            after_state: None,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn download_evidence(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;

    let row: Option<(
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        String,
    )> = sqlx::query_as(
        r#"SELECT "filePath", "originalFilename", "mimeType", "assetId", "entityType", "entityId" FROM "Evidence" WHERE id = $1"#,
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?;

    let Some((Some(file_path), orig_name, mime_type, stored_asset_id, entity_type, entity_id)) =
        row
    else {
        return Err(AppError::NotFound("Evidence file not found.".to_string()));
    };
    let asset_id = match stored_asset_id {
        Some(aid) => Some(aid),
        None => resolve_evidence_asset_id(&state.pool, &entity_type, &entity_id)
            .await
            .ok()
            .flatten(),
    };
    if let Some(ref aid) = asset_id {
        let scope = load_asset_scope(&state.pool, aid).await?;
        ensure_asset_read(&session, &scope)?;
    } else if session.role == RoleCode::AssetOwner {
        return Err(AppError::NotFound("Evidence file not found.".to_string()));
    }

    let full_path = std::path::Path::new(&state.config.upload_dir).join(&file_path);
    let data = tokio::fs::read(&full_path)
        .await
        .map_err(|_| AppError::NotFound("Stored file missing on disk.".to_string()))?;

    let ct = mime_type.unwrap_or_else(|| "application/octet-stream".to_string());
    let fname = orig_name.unwrap_or_else(|| "evidence.bin".to_string());

    Ok((
        [
            (header::CONTENT_TYPE, ct),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{fname}\""),
            ),
        ],
        data,
    )
        .into_response())
}
