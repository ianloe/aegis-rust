use axum::{
    Json,
    extract::State,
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
    csv_util::{parse_csv, to_csv},
    error::{AppError, AppResult},
    governance::risk_scoring::{RiskAppetiteThresholds, evaluate_risk_posture},
    models::{
        ActionStatus, ControlEffectiveness, IncidentStatus, RiskCategory, RiskStatus,
        RiskTreatment, RoleCode, Severity,
    },
    rbac::{Permission, ensure_asset_write, load_asset_scope},
    state::AppState,
};

pub async fn list_risks(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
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
        i32,
        i32,
        i32,
        i32,
        Option<f64>,
        String,
        DateTime<Utc>,
        String,
        String,
        String,
    )> = if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
            r#"
            SELECT r.id, r."riskCode", r."assetId", r.title, r.description, r.category::text,
                   r."inherentLikelihood", r."inherentImpact", r."residualLikelihood", r."residualImpact",
                   r."financialExposure", r.treatment::text, r."reviewDate", r.status::text,
                   a."assetCode", a.name
            FROM "Risk" r
            JOIN "AIAsset" a ON a.id = r."assetId"
            WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
            ORDER BY (r."residualLikelihood" * r."residualImpact") DESC, r."riskCode" ASC
            "#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"
            SELECT r.id, r."riskCode", r."assetId", r.title, r.description, r.category::text,
                   r."inherentLikelihood", r."inherentImpact", r."residualLikelihood", r."residualImpact",
                   r."financialExposure", r.treatment::text, r."reviewDate", r.status::text,
                   a."assetCode", a.name
            FROM "Risk" r
            JOIN "AIAsset" a ON a.id = r."assetId"
            ORDER BY (r."residualLikelihood" * r."residualImpact") DESC, r."riskCode" ASC
            "#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let thresholds = RiskAppetiteThresholds::default();
    let now = Utc::now();

    let risks: Vec<_> = rows
        .into_iter()
        .map(|r| {
            let eval =
                evaluate_risk_posture(r.6, r.7, r.8, r.9, Some(r.12), Some(&r.13), thresholds, now);
            json!({
                "id": r.0,
                "riskCode": r.1,
                "assetId": r.2,
                "title": r.3,
                "description": r.4,
                "category": r.5,
                "inherentLikelihood": r.6,
                "inherentImpact": r.7,
                "residualLikelihood": r.8,
                "residualImpact": r.9,
                "financialExposure": r.10,
                "treatment": r.11,
                "reviewDate": r.12,
                "status": r.13,
                "asset": { "assetCode": r.14, "name": r.15 },
                "evaluation": eval,
            })
        })
        .collect();

    Ok(Json(json!({ "risks": risks })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRiskBody {
    pub risk_code: Option<String>,
    pub asset_id: String,
    pub title: String,
    pub description: Option<String>,
    pub category: Option<String>,
    pub cause: Option<String>,
    pub impact_description: Option<String>,
    pub inherent_likelihood: i32,
    pub inherent_impact: i32,
    pub residual_likelihood: i32,
    pub residual_impact: i32,
    pub financial_exposure: Option<f64>,
    pub treatment: Option<String>,
}

pub async fn create_risk(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateRiskBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::RisksWrite),
    )
    .await?;

    let scope = load_asset_scope(&state.pool, &body.asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let id = uuid::Uuid::new_v4().to_string();
    let code = body
        .risk_code
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("RSK-{}", (Utc::now().timestamp_millis() % 9000) + 1000));
    let cat = body
        .category
        .as_deref()
        .and_then(RiskCategory::from_str_opt)
        .unwrap_or(RiskCategory::Operational);
    let tr = body
        .treatment
        .as_deref()
        .and_then(RiskTreatment::from_str_opt)
        .unwrap_or(RiskTreatment::Mitigate);

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO "Risk"
          (id, "riskCode", "assetId", title, description, category, cause, "impactDescription",
           "inherentLikelihood", "inherentImpact", "residualLikelihood", "residualImpact",
           "financialExposure", "ownerId", treatment, "reviewDate", status, "createdAt", "updatedAt")
        VALUES ($1, $2, $3, $4, $5, $6::"RiskCategory", $7, $8, $9, $10, $11, $12, $13, $14,
                $15::"RiskTreatment", NOW() + INTERVAL '90 days', 'OPEN', NOW(), NOW())
        "#,
    )
    .bind(&id)
    .bind(&code)
    .bind(&body.asset_id)
    .bind(body.title.trim())
    .bind(body.description.unwrap_or_default().trim())
    .bind(cat.as_str())
    .bind(body.cause.unwrap_or_else(|| "Operational AI usage".to_string()))
    .bind(body.impact_description.unwrap_or_else(|| "Potential governance impact".to_string()))
    .bind(body.inherent_likelihood.clamp(1, 5))
    .bind(body.inherent_impact.clamp(1, 5))
    .bind(body.residual_likelihood.clamp(1, 5))
    .bind(body.residual_impact.clamp(1, 5))
    .bind(body.financial_exposure)
    .bind(&session.id)
    .bind(tr.as_str())
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "RISK_CREATED".to_string(),
            entity_type: "RISK".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(json!({ "riskCode": code, "title": body.title })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "risk": { "id": id, "riskCode": code } })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateRiskBody {
    pub id: String,
    pub status: Option<String>,
    pub residual_likelihood: Option<i32>,
    pub residual_impact: Option<i32>,
}

pub async fn update_risk(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<UpdateRiskBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::RisksWrite),
    )
    .await?;

    let mut tx = state.pool.begin().await?;
    let risk_row: Option<(String, String, i32, i32)> = sqlx::query_as(
        r#"SELECT "assetId", status::text, "residualLikelihood", "residualImpact" FROM "Risk" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&body.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((asset_id, prev_status, prev_rl, prev_ri)) = risk_row else {
        return Err(AppError::NotFound("Risk not found.".to_string()));
    };
    let scope = load_asset_scope(&state.pool, &asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let mut next_status = prev_status.clone();
    let mut next_rl = prev_rl;
    let mut next_ri = prev_ri;

    if let Some(st) = body.status.as_deref().and_then(RiskStatus::from_str_opt) {
        next_status = st.as_str().to_string();
        sqlx::query(
            r#"UPDATE "Risk" SET status = $1::"RiskStatus", "updatedAt" = NOW() WHERE id = $2"#,
        )
        .bind(st.as_str())
        .bind(&body.id)
        .execute(&mut *tx)
        .await?;
    }
    if let (Some(rl), Some(ri)) = (body.residual_likelihood, body.residual_impact) {
        next_rl = rl.clamp(1, 5);
        next_ri = ri.clamp(1, 5);
        sqlx::query(r#"UPDATE "Risk" SET "residualLikelihood" = $1, "residualImpact" = $2, "updatedAt" = NOW() WHERE id = $3"#)
            .bind(next_rl)
            .bind(next_ri)
            .bind(&body.id)
            .execute(&mut *tx)
            .await?;
    } else if let Some(rl) = body.residual_likelihood {
        next_rl = rl.clamp(1, 5);
        sqlx::query(
            r#"UPDATE "Risk" SET "residualLikelihood" = $1, "updatedAt" = NOW() WHERE id = $2"#,
        )
        .bind(next_rl)
        .bind(&body.id)
        .execute(&mut *tx)
        .await?;
    } else if let Some(ri) = body.residual_impact {
        next_ri = ri.clamp(1, 5);
        sqlx::query(
            r#"UPDATE "Risk" SET "residualImpact" = $1, "updatedAt" = NOW() WHERE id = $2"#,
        )
        .bind(next_ri)
        .bind(&body.id)
        .execute(&mut *tx)
        .await?;
    }

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "RISK_UPDATED".to_string(),
            entity_type: "RISK".to_string(),
            entity_id: body.id,
            before_state: Some(json!({
                "status": prev_status,
                "residualLikelihood": prev_rl,
                "residualImpact": prev_ri,
            })),
            after_state: Some(json!({
                "status": next_status,
                "residualLikelihood": next_rl,
                "residualImpact": next_ri,
            })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn export_risks_csv(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;

    let rows: Vec<(String, String, String, String, i32, i32, i32, i32, String)> = if session.role
        == RoleCode::AssetOwner
    {
        sqlx::query_as(
                r#"
                SELECT r."riskCode", a."assetCode", r.title, r.category::text,
                       r."inherentLikelihood", r."inherentImpact", r."residualLikelihood", r."residualImpact",
                       r.status::text
                FROM "Risk" r
                JOIN "AIAsset" a ON a.id = r."assetId"
                WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
                ORDER BY r."riskCode" ASC
                "#,
            )
            .bind(&session.id)
            .bind(&session.business_unit_id)
            .fetch_all(&state.pool)
            .await?
    } else {
        sqlx::query_as(
                r#"
                SELECT r."riskCode", a."assetCode", r.title, r.category::text,
                       r."inherentLikelihood", r."inherentImpact", r."residualLikelihood", r."residualImpact",
                       r.status::text
                FROM "Risk" r
                JOIN "AIAsset" a ON a.id = r."assetId"
                ORDER BY r."riskCode" ASC
                "#,
            )
            .fetch_all(&state.pool)
            .await?
    };

    let csv_rows: Vec<Vec<String>> = rows
        .into_iter()
        .map(|r| {
            vec![
                r.0,
                r.1,
                r.2,
                r.3,
                r.4.to_string(),
                r.5.to_string(),
                r.6.to_string(),
                r.7.to_string(),
                r.8,
            ]
        })
        .collect();

    let csv_text = to_csv(
        &[
            "riskCode",
            "assetCode",
            "title",
            "category",
            "inherentLikelihood",
            "inherentImpact",
            "residualLikelihood",
            "residualImpact",
            "status",
        ],
        &csv_rows,
    );

    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"aegis-risks.csv\"",
            ),
        ],
        csv_text,
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct CsvBody {
    pub csv: String,
}

pub async fn import_risks_csv(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CsvBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::RisksWrite),
    )
    .await?;

    let parsed = parse_csv(&body.csv);
    let mut imported = 0usize;
    let mut tx = state.pool.begin().await?;

    for row in parsed.rows {
        let Some(title) = row.get("title").filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(asset_code) = row.get("assetCode").filter(|s| !s.is_empty()) else {
            continue;
        };
        let asset_row: Option<(String,)> =
            sqlx::query_as(r#"SELECT id FROM "AIAsset" WHERE "assetCode" = $1"#)
                .bind(asset_code)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((asset_id,)) = asset_row else {
            continue;
        };
        let scope = load_asset_scope(&state.pool, &asset_id).await?;
        ensure_asset_write(&session, &scope)?;

        let code = row
            .get("riskCode")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("RSK-{}", (Utc::now().timestamp_millis() % 9000) + 1000));

        let inh_l = row
            .get("inherentLikelihood")
            .and_then(|s| s.parse().ok())
            .unwrap_or(3)
            .clamp(1, 5);
        let inh_i = row
            .get("inherentImpact")
            .and_then(|s| s.parse().ok())
            .unwrap_or(3)
            .clamp(1, 5);
        let res_l = row
            .get("residualLikelihood")
            .and_then(|s| s.parse().ok())
            .unwrap_or(2)
            .clamp(1, 5);
        let res_i = row
            .get("residualImpact")
            .and_then(|s| s.parse().ok())
            .unwrap_or(2)
            .clamp(1, 5);

        sqlx::query(
            r#"
            INSERT INTO "Risk"
              (id, "riskCode", "assetId", title, description, category, cause, "impactDescription",
               "inherentLikelihood", "inherentImpact", "residualLikelihood", "residualImpact",
               "ownerId", treatment, "reviewDate", status, "createdAt", "updatedAt")
            VALUES ($1, $2, $3, $4, '', 'OPERATIONAL', 'Imported', 'Imported',
                    $5, $6, $7, $8, $9, 'MITIGATE', NOW() + INTERVAL '90 days', 'OPEN', NOW(), NOW())
            ON CONFLICT ("riskCode") DO UPDATE SET title = EXCLUDED.title, "updatedAt" = NOW()
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&code)
        .bind(&asset_id)
        .bind(title)
        .bind(inh_l)
        .bind(inh_i)
        .bind(res_l)
        .bind(res_i)
        .bind(&session.id)
        .execute(&mut *tx)
        .await?;

        imported += 1;
    }

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "RISKS_IMPORTED".to_string(),
            entity_type: "RISK".to_string(),
            entity_id: "BULK".to_string(),
            before_state: None,
            after_state: Some(json!({ "imported": imported })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true, "imported": imported })).into_response())
}

pub async fn list_controls(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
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
        Option<DateTime<Utc>>,
        String,
        Option<String>,
    )> = sqlx::query_as(
        r#"
            SELECT id, "controlCode", title, description, "testFrequency",
                   "lastTestedAt", effectiveness::text, "testNotes"
            FROM "Control"
            ORDER BY "controlCode" ASC
            "#,
    )
    .fetch_all(&state.pool)
    .await?;

    let controls: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "controlCode": r.1,
                "title": r.2,
                "description": r.3,
                "testFrequency": r.4,
                "lastTestedAt": r.5,
                "effectiveness": r.6,
                "testNotes": r.7,
            })
        })
        .collect();

    Ok(Json(json!({ "controls": controls })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateControlBody {
    pub control_code: Option<String>,
    pub title: String,
    pub description: Option<String>,
    pub test_frequency: Option<String>,
}

pub async fn create_control(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateControlBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::ControlsTest),
    )
    .await?;

    let id = uuid::Uuid::new_v4().to_string();
    let code = body
        .control_code
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("CTL-{}", (Utc::now().timestamp_millis() % 900) + 100));

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO "Control"
          (id, "controlCode", title, description, "ownerId", "testFrequency", effectiveness, "createdAt", "updatedAt")
        VALUES ($1, $2, $3, $4, $5, $6, 'NOT_TESTED', NOW(), NOW())
        "#,
    )
    .bind(&id)
    .bind(&code)
    .bind(body.title.trim())
    .bind(body.description.unwrap_or_default().trim())
    .bind(&session.id)
    .bind(body.test_frequency.unwrap_or_else(|| "QUARTERLY".to_string()))
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "CONTROL_CREATED".to_string(),
            entity_type: "CONTROL".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(json!({ "controlCode": code })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "control": { "id": id, "controlCode": code } })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestControlBody {
    pub id: String,
    pub effectiveness: String,
    pub test_notes: Option<String>,
}

pub async fn patch_control(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<TestControlBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::ControlsTest),
    )
    .await?;

    let eff = ControlEffectiveness::from_str_opt(&body.effectiveness)
        .ok_or_else(|| AppError::BadRequest("Invalid effectiveness.".to_string()))?;

    let mut tx = state.pool.begin().await?;
    let before: Option<(String, Option<String>)> = sqlx::query_as(
        r#"SELECT effectiveness::text, "testNotes" FROM "Control" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&body.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((prev_eff, prev_notes)) = before else {
        return Err(AppError::NotFound("Control not found.".to_string()));
    };

    sqlx::query(
        r#"
        UPDATE "Control"
        SET effectiveness = $1::"ControlEffectiveness", "testNotes" = $2, "lastTestedAt" = NOW(), "updatedAt" = NOW()
        WHERE id = $3
        "#,
    )
    .bind(eff.as_str())
    .bind(&body.test_notes)
    .bind(&body.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "CONTROL_UPDATED".to_string(),
            entity_type: "CONTROL".to_string(),
            entity_id: body.id,
            before_state: Some(json!({ "effectiveness": prev_eff, "testNotes": prev_notes })),
            after_state: Some(
                json!({ "effectiveness": eff.as_str(), "testNotes": body.test_notes }),
            ),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn list_incidents(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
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
        bool,
        DateTime<Utc>,
        String,
        String,
        String,
        Option<String>,
        Option<DateTime<Utc>>,
        String,
        String,
    )> = if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
            r#"
            SELECT i.id, i."incidentCode", i."assetId", i.title, i."isNearMiss", i."occurredAt",
                   i.severity::text, i.description, i.status::text, i."regulatoryFramework",
                   i."notificationDueAt", a."assetCode", a.name
            FROM "Incident" i
            JOIN "AIAsset" a ON a.id = i."assetId"
            WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
            ORDER BY i."occurredAt" DESC
            "#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"
            SELECT i.id, i."incidentCode", i."assetId", i.title, i."isNearMiss", i."occurredAt",
                   i.severity::text, i.description, i.status::text, i."regulatoryFramework",
                   i."notificationDueAt", a."assetCode", a.name
            FROM "Incident" i
            JOIN "AIAsset" a ON a.id = i."assetId"
            ORDER BY i."occurredAt" DESC
            "#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let incidents: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "incidentCode": r.1,
                "assetId": r.2,
                "title": r.3,
                "isNearMiss": r.4,
                "occurredAt": r.5,
                "severity": r.6,
                "description": r.7,
                "status": r.8,
                "regulatoryFramework": r.9,
                "notificationDueAt": r.10,
                "asset": { "assetCode": r.11, "name": r.12 },
            })
        })
        .collect();

    Ok(Json(json!({ "incidents": incidents })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateIncidentBody {
    pub asset_id: String,
    pub title: String,
    pub description: Option<String>,
    pub severity: Option<String>,
    pub is_near_miss: Option<bool>,
    pub regulatory_framework: Option<String>,
}

pub async fn create_incident(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateIncidentBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::IncidentsWrite),
    )
    .await?;

    let scope = load_asset_scope(&state.pool, &body.asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let id = uuid::Uuid::new_v4().to_string();
    let code = format!("INC-{}", (Utc::now().timestamp_millis() % 9000) + 1000);
    let sev = body
        .severity
        .as_deref()
        .and_then(Severity::from_str_opt)
        .unwrap_or(Severity::Medium);

    let title = body.title.trim().to_string();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO "Incident"
          (id, "incidentCode", "assetId", title, "isNearMiss", "occurredAt", severity, description,
           "regulatoryFramework", status, "reportedById", "createdAt", "updatedAt")
        VALUES ($1, $2, $3, $4, $5, NOW(), $6::"Severity", $7, $8, 'OPEN', $9, NOW(), NOW())
        "#,
    )
    .bind(&id)
    .bind(&code)
    .bind(&body.asset_id)
    .bind(&title)
    .bind(body.is_near_miss.unwrap_or(false))
    .bind(sev.as_str())
    .bind(body.description.unwrap_or_default().trim())
    .bind(&body.regulatory_framework)
    .bind(&session.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "INCIDENT_CREATED".to_string(),
            entity_type: "INCIDENT".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(
                json!({ "incidentCode": code, "title": title, "severity": sev.as_str() }),
            ),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "incident": { "id": id, "incidentCode": code } })),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchIncidentBody {
    pub id: String,
    pub status: String,
    pub root_cause: Option<String>,
    pub lessons_learned: Option<String>,
}

pub async fn patch_incident(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<PatchIncidentBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::IncidentsWrite),
    )
    .await?;

    let inc_row: Option<(String,)> =
        sqlx::query_as(r#"SELECT "assetId" FROM "Incident" WHERE id = $1"#)
            .bind(&body.id)
            .fetch_optional(&state.pool)
            .await?;
    let Some((asset_id,)) = inc_row else {
        return Err(AppError::NotFound("Incident not found.".to_string()));
    };
    let scope = load_asset_scope(&state.pool, &asset_id).await?;
    ensure_asset_write(&session, &scope)?;

    let st = IncidentStatus::from_str_opt(&body.status)
        .ok_or_else(|| AppError::BadRequest("Invalid incident status.".to_string()))?;

    let mut tx = state.pool.begin().await?;
    let before: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
        r#"SELECT status::text, "rootCause", "lessonsLearned" FROM "Incident" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&body.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((prev_status, prev_rc, prev_ll)) = before else {
        return Err(AppError::NotFound("Incident not found.".to_string()));
    };

    sqlx::query(
        r#"
        UPDATE "Incident"
        SET status = $1::"IncidentStatus",
            "rootCause" = COALESCE($2, "rootCause"),
            "lessonsLearned" = COALESCE($3, "lessonsLearned"),
            "updatedAt" = NOW()
        WHERE id = $4
        "#,
    )
    .bind(st.as_str())
    .bind(&body.root_cause)
    .bind(&body.lessons_learned)
    .bind(&body.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "INCIDENT_UPDATED".to_string(),
            entity_type: "INCIDENT".to_string(),
            entity_id: body.id,
            before_state: Some(
                json!({ "status": prev_status, "rootCause": prev_rc, "lessonsLearned": prev_ll }),
            ),
            after_state: Some(json!({
                "status": st.as_str(),
                "rootCause": body.root_cause.or(prev_rc),
                "lessonsLearned": body.lessons_learned.or(prev_ll),
            })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn list_actions(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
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
        Option<String>,
        Option<String>,
        DateTime<Utc>,
        String,
        String,
        Option<String>,
    )> = if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
            r#"
            SELECT act.id, act.title, act.description, act."assetId", act."dueDate",
                   act.status::text, act."sourceType", a."assetCode"
            FROM "Action" act
            LEFT JOIN "AIAsset" a ON a.id = act."assetId"
            WHERE (act."ownerId" = $1 OR a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
            ORDER BY act."dueDate" ASC
            "#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"
            SELECT act.id, act.title, act.description, act."assetId", act."dueDate",
                   act.status::text, act."sourceType", a."assetCode"
            FROM "Action" act
            LEFT JOIN "AIAsset" a ON a.id = act."assetId"
            ORDER BY act."dueDate" ASC
            "#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let actions: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "title": r.1,
                "description": r.2,
                "assetId": r.3,
                "dueDate": r.4,
                "status": r.5,
                "sourceType": r.6,
                "assetCode": r.7,
            })
        })
        .collect();

    Ok(Json(json!({ "actions": actions })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateActionBody {
    pub title: String,
    pub description: Option<String>,
    pub asset_id: Option<String>,
    pub due_date: Option<String>,
    pub source_type: Option<String>,
}

pub async fn create_action(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateActionBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::ActionsWrite),
    )
    .await?;

    if let Some(ref aid) = body.asset_id {
        let scope = load_asset_scope(&state.pool, aid).await?;
        ensure_asset_write(&session, &scope)?;
    } else if session.role == RoleCode::AssetOwner {
        return Err(AppError::Forbidden(
            "Asset Owners must scope actions to an assigned asset.".to_string(),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let due = body
        .due_date
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|| Utc::now() + chrono::Duration::days(14));

    let title = body.title.trim().to_string();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO "Action"
          (id, title, description, "assetId", "ownerId", "dueDate", status, "sourceType", "createdAt", "updatedAt")
        VALUES ($1, $2, $3, $4, $5, $6, 'OPEN', $7, NOW(), NOW())
        "#,
    )
    .bind(&id)
    .bind(&title)
    .bind(&body.description)
    .bind(&body.asset_id)
    .bind(&session.id)
    .bind(due)
    .bind(body.source_type.unwrap_or_else(|| "MANUAL".to_string()))
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "ACTION_CREATED".to_string(),
            entity_type: "ACTION".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(json!({ "title": title, "assetId": body.asset_id })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(json!({ "action": { "id": id } }))).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchActionBody {
    pub id: String,
    pub status: String,
}

pub async fn patch_action(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<PatchActionBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::ActionsWrite),
    )
    .await?;

    let act_row: Option<(Option<String>, String)> =
        sqlx::query_as(r#"SELECT "assetId", "ownerId" FROM "Action" WHERE id = $1"#)
            .bind(&body.id)
            .fetch_optional(&state.pool)
            .await?;
    let Some((asset_id_opt, owner_id)) = act_row else {
        return Err(AppError::NotFound("Action not found.".to_string()));
    };
    if let Some(ref aid) = asset_id_opt {
        let scope = load_asset_scope(&state.pool, aid).await?;
        ensure_asset_write(&session, &scope)?;
    } else if session.role == RoleCode::AssetOwner && owner_id != session.id {
        return Err(AppError::Forbidden(
            "Insufficient permissions for this action.".to_string(),
        ));
    }

    let st = ActionStatus::from_str_opt(&body.status)
        .ok_or_else(|| AppError::BadRequest("Invalid action status.".to_string()))?;

    let mut tx = state.pool.begin().await?;
    let before: Option<(String,)> =
        sqlx::query_as(r#"SELECT status::text FROM "Action" WHERE id = $1 FOR UPDATE"#)
            .bind(&body.id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((prev_status,)) = before else {
        return Err(AppError::NotFound("Action not found.".to_string()));
    };

    sqlx::query(
        r#"UPDATE "Action" SET status = $1::"ActionStatus", "updatedAt" = NOW() WHERE id = $2"#,
    )
    .bind(st.as_str())
    .bind(&body.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "ACTION_UPDATED".to_string(),
            entity_type: "ACTION".to_string(),
            entity_id: body.id,
            before_state: Some(json!({ "status": prev_status })),
            after_state: Some(json!({ "status": st.as_str() })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}
