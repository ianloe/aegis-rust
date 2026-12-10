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
    governance::frame_scoring::{FrameScoreInput, compute_frame_summary},
    models::{AuthorityDecisionType, FrameDimension, MetricClassification, RoleCode},
    rbac::{Permission, ensure_asset_read, ensure_asset_write, load_asset_scope},
    state::AppState,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetIdQuery {
    pub asset_id: Option<String>,
}

pub async fn list_frame_assessments(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<AssetIdQuery>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;

    let criteria: Vec<(
        String,
        String,
        String,
        String,
        String,
        serde_json::Value,
        i32,
    )> = sqlx::query_as(
        r#"
            SELECT id, dimension::text, code, title, description, "rubricJson", "sortOrder"
            FROM "FrameCriterion"
            WHERE "isActive" = true
            ORDER BY "sortOrder" ASC
            "#,
    )
    .fetch_all(&state.pool)
    .await?;

    let assessments: Vec<(
        String,
        String,
        String,
        DateTime<Utc>,
        String,
        f64,
        Option<String>,
        String,
        String,
    )> = if let Some(ref asset_id) = q.asset_id {
        let scope = load_asset_scope(&state.pool, asset_id).await?;
        ensure_asset_read(&session, &scope)?;
        sqlx::query_as(
                r#"
                SELECT f.id, f."assetId", f."assessorId", f."assessedAt", f.status, f."overallScore", f.notes,
                       a."assetCode", a.name
                FROM "FrameAssessment" f
                JOIN "AIAsset" a ON a.id = f."assetId"
                WHERE f."assetId" = $1
                ORDER BY f."assessedAt" DESC
                "#,
            )
            .bind(&scope.id)
            .fetch_all(&state.pool)
            .await?
    } else if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
                r#"
                SELECT f.id, f."assetId", f."assessorId", f."assessedAt", f.status, f."overallScore", f.notes,
                       a."assetCode", a.name
                FROM "FrameAssessment" f
                JOIN "AIAsset" a ON a.id = f."assetId"
                WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
                ORDER BY f."assessedAt" DESC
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
                SELECT f.id, f."assetId", f."assessorId", f."assessedAt", f.status, f."overallScore", f.notes,
                       a."assetCode", a.name
                FROM "FrameAssessment" f
                JOIN "AIAsset" a ON a.id = f."assetId"
                ORDER BY f."assessedAt" DESC
                LIMIT 100
                "#,
            )
            .fetch_all(&state.pool)
            .await?
    };

    let criteria_json: Vec<_> = criteria
        .into_iter()
        .map(|(id, dim, code, title, desc, rubric, sort_order)| {
            json!({
                "id": id,
                "dimension": dim,
                "code": code,
                "title": title,
                "description": desc,
                "rubricJson": rubric,
                "sortOrder": sort_order,
            })
        })
        .collect();

    let assessment_ids: Vec<String> = assessments.iter().map(|a| a.0.clone()).collect();
    let score_rows: Vec<(String, String, i32, String, String, String, String, String)> =
        if assessment_ids.is_empty() {
            Vec::new()
        } else {
            sqlx::query_as(
                r#"
                SELECT s."assessmentId", s."criterionId", s.score, s.rationale,
                       s."metricClassification"::text, c.dimension::text, c.code, c.title
                FROM "FrameAssessmentScore" s
                JOIN "FrameCriterion" c ON c.id = s."criterionId"
                WHERE s."assessmentId" = ANY($1)
                ORDER BY c."sortOrder" ASC
                "#,
            )
            .bind(&assessment_ids)
            .fetch_all(&state.pool)
            .await?
        };

    let mut scores_by_assessment: std::collections::HashMap<String, Vec<serde_json::Value>> =
        std::collections::HashMap::new();
    for (aid, cid, score, rationale, metric_cls, dim, code, title) in score_rows {
        scores_by_assessment.entry(aid).or_default().push(json!({
            "criterionId": cid,
            "score": score,
            "rationale": rationale,
            "metricClassification": metric_cls,
            "criterion": { "dimension": dim, "code": code, "title": title },
        }));
    }

    let assessments_json: Vec<_> = assessments
        .into_iter()
        .map(
            |(
                id,
                asset_id,
                assessor_id,
                assessed_at,
                status,
                overall_score,
                notes,
                asset_code,
                asset_name,
            )| {
                let sc = scores_by_assessment.remove(&id).unwrap_or_default();
                json!({
                    "id": id,
                    "assetId": asset_id,
                    "assessorId": assessor_id,
                    "assessedAt": assessed_at,
                    "status": status,
                    "overallScore": overall_score,
                    "notes": notes,
                    "asset": { "assetCode": asset_code, "name": asset_name },
                    "scores": sc,
                })
            },
        )
        .collect();

    Ok(Json(json!({
        "criteria": criteria_json,
        "assessments": assessments_json,
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameScoreItem {
    pub criterion_id: String,
    pub score: i32,
    pub rationale: String,
    pub metric_classification: Option<String>,
    pub evidence_note: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateFrameAssessmentBody {
    pub asset_id: String,
    pub notes: Option<String>,
    pub scores: Vec<FrameScoreItem>,
}

pub async fn create_frame_assessment(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateFrameAssessmentBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::FrameAssess),
    )
    .await?;

    let scope = load_asset_scope(&state.pool, &body.asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    if body.scores.is_empty() {
        return Err(AppError::BadRequest(
            "At least one criterion score is required.".to_string(),
        ));
    }

    let crit_rows: Vec<(String, String)> =
        sqlx::query_as(r#"SELECT id, dimension::text FROM "FrameCriterion""#)
            .fetch_all(&state.pool)
            .await?;
    let dim_map: std::collections::HashMap<String, FrameDimension> = crit_rows
        .into_iter()
        .filter_map(|(id, d)| FrameDimension::from_str_opt(&d).map(|dim| (id, dim)))
        .collect();

    let mut summary_inputs = Vec::new();
    for s in &body.scores {
        let Some(&dim) = dim_map.get(&s.criterion_id) else {
            return Err(AppError::BadRequest(format!(
                "Unknown criterionId: {}",
                s.criterion_id
            )));
        };
        let mc = s
            .metric_classification
            .as_deref()
            .and_then(MetricClassification::from_str_opt)
            .unwrap_or(MetricClassification::None);
        summary_inputs.push(FrameScoreInput {
            dimension: dim,
            score: s.score as f64,
            metric_classification: mc,
        });
    }

    let summary = compute_frame_summary(&summary_inputs);
    let assessment_id = uuid::Uuid::new_v4().to_string();

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO "FrameAssessment"
          (id, "assetId", "assessorId", "assessedAt", status, "overallScore", notes, "createdAt", "updatedAt")
        VALUES ($1, $2, $3, NOW(), 'COMPLETED', $4, $5, NOW(), NOW())
        "#,
    )
    .bind(&assessment_id)
    .bind(&body.asset_id)
    .bind(&session.id)
    .bind(summary.overall_score)
    .bind(&body.notes)
    .execute(&mut *tx)
    .await?;

    for s in &body.scores {
        let mc = s
            .metric_classification
            .as_deref()
            .and_then(MetricClassification::from_str_opt)
            .unwrap_or(MetricClassification::None);
        sqlx::query(
            r#"
            INSERT INTO "FrameScore"
              (id, "assessmentId", "criterionId", score, rationale, "metricClassification", "evidenceNote")
            VALUES ($1, $2, $3, $4, $5, $6::"MetricClassification", $7)
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&assessment_id)
        .bind(&s.criterion_id)
        .bind(s.score.clamp(0, 4))
        .bind(s.rationale.trim())
        .bind(mc.as_str())
        .bind(&s.evidence_note)
        .execute(&mut *tx)
        .await?;
    }
    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "FRAME_ASSESSMENT_CREATED".to_string(),
            entity_type: "FRAME_ASSESSMENT".to_string(),
            entity_id: assessment_id.clone(),
            before_state: None,
            after_state: Some(
                json!({ "assetId": body.asset_id, "overallScore": summary.overall_score }),
            ),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "assessment": {
                "id": assessment_id,
                "overallScore": summary.overall_score,
            },
            "summary": summary
        })),
    )
        .into_response())
}

pub async fn list_authority_rules(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<AssetIdQuery>,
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
        i32,
        String,
        String,
        Option<String>,
        DateTime<Utc>,
        bool,
        String,
        String,
    )> = if let Some(ref asset_id) = q.asset_id {
        let scope = load_asset_scope(&state.pool, asset_id).await?;
        ensure_asset_read(&session, &scope)?;
        sqlx::query_as(
            r#"
                SELECT r.id, r."assetId", r.version, r."decisionType"::text, r."scopeDescription",
                       r.conditions, r."effectiveFrom", r."isActive", a."assetCode", a.name
                FROM "AuthorityRule" r
                JOIN "AIAsset" a ON a.id = r."assetId"
                WHERE r."assetId" = $1
                ORDER BY r."createdAt" DESC
                "#,
        )
        .bind(&scope.id)
        .fetch_all(&state.pool)
        .await?
    } else if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
            r#"
                SELECT r.id, r."assetId", r.version, r."decisionType"::text, r."scopeDescription",
                       r.conditions, r."effectiveFrom", r."isActive", a."assetCode", a.name
                FROM "AuthorityRule" r
                JOIN "AIAsset" a ON a.id = r."assetId"
                WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
                ORDER BY r."createdAt" DESC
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
                SELECT r.id, r."assetId", r.version, r."decisionType"::text, r."scopeDescription",
                       r.conditions, r."effectiveFrom", r."isActive", a."assetCode", a.name
                FROM "AuthorityRule" r
                JOIN "AIAsset" a ON a.id = r."assetId"
                ORDER BY r."createdAt" DESC
                LIMIT 200
                "#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let rules: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "assetId": r.1,
                "version": r.2,
                "decisionType": r.3,
                "scopeDescription": r.4,
                "conditions": r.5,
                "effectiveFrom": r.6,
                "isActive": r.7,
                "asset": { "assetCode": r.8, "name": r.9 },
            })
        })
        .collect();

    Ok(Json(json!({ "rules": rules })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAuthorityRuleBody {
    pub asset_id: String,
    pub decision_type: String,
    pub scope_description: String,
    pub conditions: Option<String>,
}

pub async fn create_authority_rule(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateAuthorityRuleBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AuthorityWrite),
    )
    .await?;

    let scope = load_asset_scope(&state.pool, &body.asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let dt = AuthorityDecisionType::from_str_opt(&body.decision_type)
        .ok_or_else(|| AppError::BadRequest("Invalid decisionType.".to_string()))?;

    let mut tx = state.pool.begin().await?;
    let max_ver: (Option<i32>,) =
        sqlx::query_as(r#"SELECT MAX(version) FROM "AuthorityRule" WHERE "assetId" = $1"#)
            .bind(&body.asset_id)
            .fetch_one(&mut *tx)
            .await?;

    let version = max_ver.0.unwrap_or(0) + 1;
    let id = uuid::Uuid::new_v4().to_string();

    sqlx::query(
        r#"
        INSERT INTO "AuthorityRule"
          (id, "assetId", version, "decisionType", "scopeDescription", conditions, "effectiveFrom", "isActive", "createdById", "createdAt")
        VALUES ($1, $2, $3, $4::"AuthorityDecisionType", $5, $6, NOW(), true, $7, NOW())
        "#,
    )
    .bind(&id)
    .bind(&body.asset_id)
    .bind(version)
    .bind(dt.as_str())
    .bind(body.scope_description.trim())
    .bind(&body.conditions)
    .bind(&session.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "AUTHORITY_RULE_CREATED".to_string(),
            entity_type: "AUTHORITY_RULE".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(json!({ "assetId": body.asset_id, "decisionType": dt.as_str(), "version": version })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "rule": { "id": id, "version": version } })),
    )
        .into_response())
}
