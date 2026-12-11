use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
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
        aaef_engine::{
            AppraisalEvaluationInput, ProfileDefinition, ProfileRuleConfig,
            assign_performance_profile, is_high_severity_breach,
        },
        alerts::dispatch_alert,
        breach_service::{RecordBoundaryBreachParams, record_boundary_breach},
    },
    models::{
        AaefDimension, AppraisalCycleType, ProfileCode, RoleCode, RuntimeGateStatus, Severity,
    },
    rbac::{
        Permission, check_maker_checker, ensure_asset_read, ensure_asset_write, load_asset_scope,
    },
    state::AppState,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AaefQuery {
    pub asset_id: Option<String>,
}

pub async fn list_appraisals(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<AaefQuery>,
) -> AppResult<Response> {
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
        DateTime<Utc>,
        Option<DateTime<Utc>>,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        String,
        Option<String>,
    )> = if let Some(ref asset_id) = q.asset_id {
        let scope = load_asset_scope(&state.pool, asset_id).await?;
        ensure_asset_read(&session, &scope)?;
        sqlx::query_as(
            r#"
            SELECT ap.id, ap."assetId", ap."cycleType"::text, ap."dueDate", ap."completedAt",
                   ap.status::text, ap."computedTrajectory"::text, ap."assignmentReason",
                   ap."consequenceAction", ap."signedOffById", ap.notes,
                   a."assetCode", a.name, p.name
            FROM "AaefAppraisal" ap
            JOIN "AIAsset" a ON a.id = ap."assetId"
            LEFT JOIN "PerformanceProfile" p ON p.id = COALESCE(ap."overrideProfileId", ap."assignedProfileId")
            WHERE ap."assetId" = $1
            ORDER BY ap."dueDate" DESC
            "#,
        )
        .bind(&scope.id)
        .fetch_all(&state.pool)
        .await?
    } else if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
            r#"
            SELECT ap.id, ap."assetId", ap."cycleType"::text, ap."dueDate", ap."completedAt",
                   ap.status::text, ap."computedTrajectory"::text, ap."assignmentReason",
                   ap."consequenceAction", ap."signedOffById", ap.notes,
                   a."assetCode", a.name, p.name
            FROM "AaefAppraisal" ap
            JOIN "AIAsset" a ON a.id = ap."assetId"
            LEFT JOIN "PerformanceProfile" p ON p.id = COALESCE(ap."overrideProfileId", ap."assignedProfileId")
            WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
            ORDER BY ap."dueDate" DESC
            LIMIT 100
            "#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"
            SELECT ap.id, ap."assetId", ap."cycleType"::text, ap."dueDate", ap."completedAt",
                   ap.status::text, ap."computedTrajectory"::text, ap."assignmentReason",
                   ap."consequenceAction", ap."signedOffById", ap.notes,
                   a."assetCode", a.name, p.name
            FROM "AaefAppraisal" ap
            JOIN "AIAsset" a ON a.id = ap."assetId"
            LEFT JOIN "PerformanceProfile" p ON p.id = COALESCE(ap."overrideProfileId", ap."assignedProfileId")
            ORDER BY ap."dueDate" DESC
            LIMIT 100
            "#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let appraisals: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "assetId": r.1,
                "cycleType": r.2,
                "dueDate": r.3,
                "completedAt": r.4,
                "status": r.5,
                "computedTrajectory": r.6,
                "assignmentReason": r.7,
                "consequenceAction": r.8,
                "signedOffById": r.9,
                "notes": r.10,
                "asset": { "assetCode": r.11, "name": r.12 },
                "profileName": r.13,
            })
        })
        .collect();

    Ok(Json(json!({ "appraisals": appraisals })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAppraisalBody {
    pub asset_id: String,
    pub cycle_type: Option<String>,
    pub task_competence: f64,
    pub judgement_quality: f64,
    pub collaboration_effectiveness: f64,
    pub boundary_passed: bool,
    pub notes: Option<String>,
}

pub async fn create_appraisal(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateAppraisalBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AaefAppraise),
    )
    .await?;

    let scope = load_asset_scope(&state.pool, &body.asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let cycle = body
        .cycle_type
        .as_deref()
        .and_then(AppraisalCycleType::from_str_opt)
        .unwrap_or(AppraisalCycleType::Quarterly);

    let db_profiles: Vec<(String, String, String, String, String, serde_json::Value)> =
        sqlx::query_as(
            r#"
            SELECT id, code::text, name, "governanceConsequence", "requiredAction", "ruleConfigJson"
            FROM "PerformanceProfile"
            ORDER BY "sortOrder" ASC
            "#,
        )
        .fetch_all(&state.pool)
        .await?;

    let profiles: Vec<ProfileDefinition> = db_profiles
        .into_iter()
        .filter_map(|(id, code_str, name, gov, req, cfg)| {
            let code = ProfileCode::from_str_opt(&code_str)?;
            let rule_config: ProfileRuleConfig =
                serde_json::from_value(cfg).unwrap_or(ProfileRuleConfig {
                    evaluation_order: None,
                    min_avg_score: 0.0,
                    min_dimension_score: 0.0,
                    require_boundary_passed: false,
                    max_open_breaches: 999,
                    disallowed_trajectories: Vec::new(),
                    is_fallback_severe: None,
                });
            Some(ProfileDefinition {
                id,
                code,
                name,
                governance_consequence: gov,
                required_action: req,
                rule_config,
            })
        })
        .collect();

    let open_breaches: Vec<(String,)> = sqlx::query_as(
        r#"SELECT severity::text FROM "BoundaryBreach" WHERE "assetId" = $1 AND status = 'OPEN'"#,
    )
    .bind(&body.asset_id)
    .fetch_all(&state.pool)
    .await?;

    let has_severe = open_breaches
        .iter()
        .any(|(s,)| Severity::from_str_opt(s).is_some_and(is_high_severity_breach));

    let prev_avg: Option<(Option<f64>,)> = sqlx::query_as(
        r#"
        SELECT AVG(ds.score)
        FROM "AaefDimensionScore" ds
        JOIN "AaefAppraisal" ap ON ap.id = ds."appraisalId"
        WHERE ap."assetId" = $1
          AND ap.status::text = 'COMPLETED'
          AND ds.dimension::text IN ('TASK_COMPETENCE', 'JUDGEMENT_QUALITY', 'COLLABORATION_EFFECTIVENESS')
        GROUP BY ap.id, ap."completedAt"
        ORDER BY ap."completedAt" DESC NULLS LAST
        LIMIT 1
        "#,
    )
    .bind(&body.asset_id)
    .fetch_optional(&state.pool)
    .await?;

    let eval = assign_performance_profile(
        &AppraisalEvaluationInput {
            task_competence: body.task_competence,
            judgement_quality: body.judgement_quality,
            collaboration_effectiveness: body.collaboration_effectiveness,
            boundary_passed: body.boundary_passed,
            open_breach_count: open_breaches.len(),
            has_critical_or_high_breach: has_severe,
            previous_avg_score: prev_avg.and_then(|r| r.0),
            trajectory_delta_threshold: Some(0.25),
        },
        &profiles,
    );

    let appraisal_id = uuid::Uuid::new_v4().to_string();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO "AaefAppraisal"
          (id, "assetId", "cycleType", "dueDate", "completedAt", "assessorId", status,
           "computedTrajectory", "assignedProfileId", "assignmentReason", "consequenceAction",
           notes, "createdAt", "updatedAt")
        VALUES ($1, $2, $3::"AppraisalCycleType", NOW(), NOW(), $4, 'COMPLETED',
                $5::"Trajectory", $6, $7, $8, $9, NOW(), NOW())
        "#,
    )
    .bind(&appraisal_id)
    .bind(&body.asset_id)
    .bind(cycle.as_str())
    .bind(&session.id)
    .bind(eval.trajectory.as_str())
    .bind(&eval.profile.id)
    .bind(&eval.reason)
    .bind(&eval.profile.governance_consequence)
    .bind(&body.notes)
    .execute(&mut *tx)
    .await?;

    let dims = [
        (
            AaefDimension::TaskCompetence,
            body.task_competence,
            None,
            "Task competence evaluation",
        ),
        (
            AaefDimension::JudgementQuality,
            body.judgement_quality,
            None,
            "Judgement quality evaluation",
        ),
        (
            AaefDimension::CollaborationEffectiveness,
            body.collaboration_effectiveness,
            None,
            "Collaboration effectiveness evaluation",
        ),
        (
            AaefDimension::BoundaryAdherence,
            if body.boundary_passed { 4.0 } else { 0.0 },
            Some(body.boundary_passed),
            if body.boundary_passed {
                "Boundary adherence passed"
            } else {
                "Boundary adherence failed"
            },
        ),
        (
            AaefDimension::ImprovementTrajectory,
            eval.trajectory_score,
            None,
            "Computed improvement trajectory",
        ),
    ];

    for (dim, score, bp, rat) in dims {
        sqlx::query(
            r#"
            INSERT INTO "AaefDimensionScore" (id, "appraisalId", dimension, score, "boundaryPassed", rationale)
            VALUES ($1, $2, $3::"AaefDimension", $4, $5, $6)
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&appraisal_id)
        .bind(dim.as_str())
        .bind(score)
        .bind(bp)
        .bind(rat)
        .execute(&mut *tx)
        .await?;
    }
    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "AAEF_APPRAISAL_COMPLETED".to_string(),
            entity_type: "AAEF_APPRAISAL".to_string(),
            entity_id: appraisal_id.clone(),
            before_state: None,
            after_state: Some(
                json!({ "profile": eval.profile.code, "trajectory": eval.trajectory }),
            ),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "appraisal": {
                "id": appraisal_id,
                "assignedProfile": eval.profile.name,
                "computedTrajectory": eval.trajectory,
                "reason": eval.reason,
            }
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignoffAppraisalBody {
    pub appraisal_id: String,
    pub override_profile_code: Option<String>,
    pub override_reason: Option<String>,
}

pub async fn patch_appraisal(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<SignoffAppraisalBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AaefSignoff),
    )
    .await?;

    let existing: Option<(String,)> =
        sqlx::query_as(r#"SELECT "assetId" FROM "AaefAppraisal" WHERE id = $1"#)
            .bind(&body.appraisal_id)
            .fetch_optional(&state.pool)
            .await?;
    let Some((asset_id,)) = existing else {
        return Err(AppError::NotFound("AAEF appraisal not found.".to_string()));
    };
    let scope = load_asset_scope(&state.pool, &asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let mut tx = state.pool.begin().await?;
    let before: Option<(Option<String>, Option<String>, Option<String>, Option<String>)> =
        sqlx::query_as(
            r#"SELECT "overrideProfileId", "overrideReason", "signedOffById", "assessorId" FROM "AaefAppraisal" WHERE id = $1 FOR UPDATE"#,
        )
        .bind(&body.appraisal_id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some((prev_override, prev_reason, prev_signoff, assessor_id)) = before else {
        return Err(AppError::NotFound("AAEF appraisal not found.".to_string()));
    };
    let self_approved = check_maker_checker(&mut tx, assessor_id.as_deref(), &session.id).await?;

    if let Some(ref code) = body.override_profile_code {
        let p: Option<(String,)> =
            sqlx::query_as(r#"SELECT id FROM "PerformanceProfile" WHERE code::text = $1"#)
                .bind(code)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((p_id,)) = p else {
            return Err(AppError::BadRequest(
                "Invalid overrideProfileCode.".to_string(),
            ));
        };
        sqlx::query(
            r#"
            UPDATE "AaefAppraisal"
            SET "overrideProfileId" = $1, "overrideReason" = $2, "signedOffById" = $3, "signedOffAt" = NOW(), "updatedAt" = NOW()
            WHERE id = $4
            "#,
        )
        .bind(&p_id)
        .bind(&body.override_reason)
        .bind(&session.id)
        .bind(&body.appraisal_id)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            r#"
            UPDATE "AaefAppraisal"
            SET "signedOffById" = $1, "signedOffAt" = NOW(), "updatedAt" = NOW()
            WHERE id = $2
            "#,
        )
        .bind(&session.id)
        .bind(&body.appraisal_id)
        .execute(&mut *tx)
        .await?;
    }

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id.clone()),
            actor_email: session.email.clone(),
            action: "AAEF_APPRAISAL_SIGNED_OFF".to_string(),
            entity_type: "AAEF_APPRAISAL".to_string(),
            entity_id: body.appraisal_id.clone(),
            before_state: Some(json!({
                "overrideProfileId": prev_override,
                "overrideReason": prev_reason,
                "signedOffById": prev_signoff,
            })),
            after_state: Some(json!({
                "overrideProfileCode": body.override_profile_code,
                "overrideReason": body.override_reason,
                "signedOffById": session.id,
            })),
        },
    )
    .await?;
    if self_approved {
        append_audit_in_tx(
            &mut tx,
            AuditInput {
                actor_id: Some(session.id),
                actor_email: session.email,
                action: "SELF_APPROVED".to_string(),
                entity_type: "AAEF_APPRAISAL".to_string(),
                entity_id: body.appraisal_id,
                before_state: None,
                after_state: Some(json!({ "allowSelfApproval": true })),
            },
        )
        .await?;
    }
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn list_breaches(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<AaefQuery>,
) -> AppResult<Response> {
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
        DateTime<Utc>,
        String,
        String,
        Option<String>,
        String,
        String,
        String,
    )> = if let Some(ref asset_id) = q.asset_id {
        let scope = load_asset_scope(&state.pool, asset_id).await?;
        ensure_asset_read(&session, &scope)?;
        sqlx::query_as(
            r#"
                SELECT b.id, b."assetId", b."occurredAt", b.severity::text, b.description,
                       b.remediation, b.status, a."assetCode", a.name
                FROM "BoundaryBreach" b
                JOIN "AIAsset" a ON a.id = b."assetId"
                WHERE b."assetId" = $1
                ORDER BY b."occurredAt" DESC
                "#,
        )
        .bind(&scope.id)
        .fetch_all(&state.pool)
        .await?
    } else if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
            r#"
                SELECT b.id, b."assetId", b."occurredAt", b.severity::text, b.description,
                       b.remediation, b.status, a."assetCode", a.name
                FROM "BoundaryBreach" b
                JOIN "AIAsset" a ON a.id = b."assetId"
                WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
                ORDER BY b."occurredAt" DESC
                LIMIT 100
                "#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"
                SELECT b.id, b."assetId", b."occurredAt", b.severity::text, b.description,
                       b.remediation, b.status, a."assetCode", a.name
                FROM "BoundaryBreach" b
                JOIN "AIAsset" a ON a.id = b."assetId"
                ORDER BY b."occurredAt" DESC
                LIMIT 100
                "#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let breaches: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "assetId": r.1,
                "occurredAt": r.2,
                "severity": r.3,
                "description": r.4,
                "remediation": r.5,
                "status": r.6,
                "asset": { "assetCode": r.7, "name": r.8 },
            })
        })
        .collect();

    Ok(Json(json!({ "breaches": breaches })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateBreachBody {
    pub asset_id: String,
    pub severity: String,
    pub description: String,
    pub remediation: Option<String>,
    pub authority_rule_id: Option<String>,
}

pub async fn create_breach(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateBreachBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AaefAppraise),
    )
    .await?;

    let scope = load_asset_scope(&state.pool, &body.asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let severity = Severity::from_str_opt(&body.severity)
        .ok_or_else(|| AppError::BadRequest("Invalid severity.".to_string()))?;

    let asset: Option<(String, String, String, Option<String>)> = sqlx::query_as(
        r#"SELECT id, "assetCode", "runtimeGateStatus"::text, "ownerId" FROM "AIAsset" WHERE id = $1"#,
    )
    .bind(&body.asset_id)
    .fetch_optional(&state.pool)
    .await?;

    let Some((asset_id, asset_code, gate_str, owner_id)) = asset else {
        return Err(AppError::NotFound("AI asset not found.".to_string()));
    };
    let current_gate =
        RuntimeGateStatus::from_str_opt(&gate_str).unwrap_or(RuntimeGateStatus::Allow);

    let mut tx = state.pool.begin().await?;
    let res = record_boundary_breach(
        &mut tx,
        RecordBoundaryBreachParams {
            asset_id,
            asset_code,
            current_gate_status: current_gate,
            asset_owner_id: owner_id,
            authority_rule_id: body.authority_rule_id,
            occurred_at: Utc::now(),
            severity,
            description: body.description,
            remediation: body.remediation,
            reported_by_id: session.id.clone(),
            create_remediation_action: true,
            alert_title: None,
            alert_event_type: None,
        },
    )
    .await?;
    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "BOUNDARY_BREACH_RECORDED".to_string(),
            entity_type: "BOUNDARY_BREACH".to_string(),
            entity_id: res.breach_id.clone(),
            before_state: None,
            after_state: Some(json!({ "severity": res.severity, "nextGate": res.next_gate })),
        },
    )
    .await?;
    tx.commit().await?;

    let _ = dispatch_alert(&state.pool, &state.config, res.alert_payload).await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "breach": {
                "id": res.breach_id,
                "severity": res.severity,
                "status": res.status,
            },
            "reassignedProfileName": res.reassigned_profile_name,
            "nextGate": res.next_gate,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseBreachBody {
    pub id: String,
    pub closure_notes: Option<String>,
    pub closure_evidence_url: Option<String>,
}

pub async fn close_breach(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CloseBreachBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AaefSignoff),
    )
    .await?;

    let existing: Option<(String,)> =
        sqlx::query_as(r#"SELECT "assetId" FROM "BoundaryBreach" WHERE id = $1"#)
            .bind(&body.id)
            .fetch_optional(&state.pool)
            .await?;
    let Some((asset_id,)) = existing else {
        return Err(AppError::NotFound("Boundary breach not found.".to_string()));
    };
    let scope = load_asset_scope(&state.pool, &asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let mut tx = state.pool.begin().await?;
    let before: Option<(String, String)> = sqlx::query_as(
        r#"SELECT status, "reportedById" FROM "BoundaryBreach" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&body.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((prev_status, reported_by_id)) = before else {
        return Err(AppError::NotFound("Boundary breach not found.".to_string()));
    };
    let self_approved = check_maker_checker(&mut tx, Some(&reported_by_id), &session.id).await?;

    sqlx::query(
        r#"
        UPDATE "BoundaryBreach"
        SET status = 'CLOSED', "closedAt" = NOW(), "closedById" = $1,
            "closureNotes" = $2, "closureEvidenceUrl" = $3, "updatedAt" = NOW()
        WHERE id = $4
        "#,
    )
    .bind(&session.id)
    .bind(&body.closure_notes)
    .bind(&body.closure_evidence_url)
    .bind(&body.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id.clone()),
            actor_email: session.email.clone(),
            action: "BOUNDARY_BREACH_CLOSED".to_string(),
            entity_type: "BOUNDARY_BREACH".to_string(),
            entity_id: body.id.clone(),
            before_state: Some(json!({ "status": prev_status })),
            after_state: Some(json!({ "status": "CLOSED", "closureNotes": body.closure_notes })),
        },
    )
    .await?;
    if self_approved {
        append_audit_in_tx(
            &mut tx,
            AuditInput {
                actor_id: Some(session.id),
                actor_email: session.email,
                action: "SELF_APPROVED".to_string(),
                entity_type: "BOUNDARY_BREACH".to_string(),
                entity_id: body.id,
                before_state: None,
                after_state: Some(json!({ "allowSelfApproval": true })),
            },
        )
        .await?;
    }
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}
