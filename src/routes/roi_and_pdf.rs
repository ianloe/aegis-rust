use axum::{
    Json,
    extract::{Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;

use crate::{
    auth::session::{SESSION_COOKIE_NAME, require_api_session},
    error::AppResult,
    governance::roi_engine::{
        BenefitEntryInput, CostEntryInput, FinancialConfig, LinkedRiskExposureInput,
        calculate_generic_roi,
    },
    models::{BenefitCategory, CostCategory, Currency, ValueConfidence},
    pdf::board_pack_pdf::{
        BoardPackData, BoardPackIncidentItem, BoardPackRiskItem, generate_board_pack_pdf_bytes,
    },
    rbac::Permission,
    state::AppState,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoiQuery {
    pub asset_id: Option<String>,
    pub currency: Option<String>,
}

pub async fn get_roi(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<RoiQuery>,
) -> AppResult<Response> {
    let token = jar.get(SESSION_COOKIE_NAME).map(|c| c.value());
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;

    let target_currency = q
        .currency
        .as_deref()
        .and_then(Currency::from_str_opt)
        .unwrap_or(Currency::Sgd);

    let cost_rows: Vec<(String, String, String, String, f64, String, String)> = if let Some(
        ref aid,
    ) = q.asset_id
    {
        sqlx::query_as(
                r#"SELECT id, "assetId", category::text, description, amount, currency::text, quarter FROM "CostItem" WHERE "assetId" = $1 ORDER BY quarter ASC"#,
            )
            .bind(aid)
            .fetch_all(&state.pool)
            .await?
    } else {
        sqlx::query_as(
                r#"SELECT id, "assetId", category::text, description, amount, currency::text, quarter FROM "CostItem" ORDER BY quarter ASC"#,
            )
            .fetch_all(&state.pool)
            .await?
    };

    let benefit_rows: Vec<(
        String,
        String,
        String,
        String,
        f64,
        f64,
        String,
        String,
        String,
    )> = if let Some(ref aid) = q.asset_id {
        sqlx::query_as(
                r#"SELECT id, "assetId", category::text, description, "plannedAmount", "actualAmount", currency::text, quarter, confidence::text FROM "BenefitItem" WHERE "assetId" = $1 ORDER BY quarter ASC"#,
            )
            .bind(aid)
            .fetch_all(&state.pool)
            .await?
    } else {
        sqlx::query_as(
                r#"SELECT id, "assetId", category::text, description, "plannedAmount", "actualAmount", currency::text, quarter, confidence::text FROM "BenefitItem" ORDER BY quarter ASC"#,
            )
            .fetch_all(&state.pool)
            .await?
    };

    let risk_rows: Vec<(i32, i32, Option<f64>, String)> = if let Some(ref aid) = q.asset_id {
        sqlx::query_as(
            r#"SELECT "residualLikelihood", "residualImpact", "financialExposure", status::text FROM "Risk" WHERE "assetId" = $1"#,
        )
        .bind(aid)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"SELECT "residualLikelihood", "residualImpact", "financialExposure", status::text FROM "Risk""#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let costs_in: Vec<CostEntryInput> = cost_rows
        .iter()
        .map(|r| CostEntryInput {
            amount: r.4,
            currency: Currency::from_str_opt(&r.5).unwrap_or(Currency::Sgd),
            quarter: r.6.clone(),
        })
        .collect();

    let benefits_in: Vec<BenefitEntryInput> = benefit_rows
        .iter()
        .map(|r| BenefitEntryInput {
            planned_amount: r.4,
            actual_amount: r.5,
            currency: Currency::from_str_opt(&r.6).unwrap_or(Currency::Sgd),
            quarter: r.7.clone(),
            confidence: ValueConfidence::from_str_opt(&r.8).unwrap_or(ValueConfidence::Estimated),
        })
        .collect();

    let risks_in: Vec<LinkedRiskExposureInput> = risk_rows
        .into_iter()
        .map(|r| LinkedRiskExposureInput {
            residual_likelihood: r.0,
            residual_impact: r.1,
            financial_exposure: r.2,
            status: Some(r.3),
        })
        .collect();

    let summary = calculate_generic_roi(
        &costs_in,
        &benefits_in,
        &risks_in,
        target_currency,
        FinancialConfig::default(),
    );

    Ok(Json(json!({
        "summary": summary,
        "costs": cost_rows.into_iter().map(|r| json!({
            "id": r.0, "assetId": r.1, "category": r.2, "description": r.3,
            "amount": r.4, "currency": r.5, "quarter": r.6
        })).collect::<Vec<_>>(),
        "benefits": benefit_rows.into_iter().map(|r| json!({
            "id": r.0, "assetId": r.1, "category": r.2, "description": r.3,
            "plannedAmount": r.4, "actualAmount": r.5, "currency": r.6,
            "quarter": r.7, "confidence": r.8
        })).collect::<Vec<_>>(),
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRoiItemBody {
    pub item_type: String, // "COST" or "BENEFIT"
    pub asset_id: String,
    pub category: String,
    pub description: String,
    pub amount: Option<f64>,
    pub planned_amount: Option<f64>,
    pub actual_amount: Option<f64>,
    pub currency: Option<String>,
    pub quarter: String,
    pub confidence: Option<String>,
}

pub async fn create_roi_item(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateRoiItemBody>,
) -> AppResult<Response> {
    let token = jar.get(SESSION_COOKIE_NAME).map(|c| c.value());
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::RoiWrite),
    )
    .await?;

    let cur = body
        .currency
        .as_deref()
        .and_then(Currency::from_str_opt)
        .unwrap_or(Currency::Sgd);
    let id = uuid::Uuid::new_v4().to_string();

    if body.item_type.eq_ignore_ascii_case("COST") {
        let cat =
            CostCategory::from_str_opt(&body.category).unwrap_or(CostCategory::InferenceCompute);
        sqlx::query(
            r#"
            INSERT INTO "CostItem" (id, "assetId", category, description, amount, currency, quarter, "createdAt", "updatedAt")
            VALUES ($1, $2, $3::"CostCategory", $4, $5, $6::"Currency", $7, NOW(), NOW())
            "#,
        )
        .bind(&id)
        .bind(&body.asset_id)
        .bind(cat.as_str())
        .bind(body.description.trim())
        .bind(body.amount.unwrap_or(0.0))
        .bind(cur.as_str())
        .bind(body.quarter.trim())
        .execute(&state.pool)
        .await?;
    } else {
        let cat =
            BenefitCategory::from_str_opt(&body.category).unwrap_or(BenefitCategory::CostAvoided);
        let conf = body
            .confidence
            .as_deref()
            .and_then(ValueConfidence::from_str_opt)
            .unwrap_or(ValueConfidence::Estimated);
        sqlx::query(
            r#"
            INSERT INTO "BenefitItem"
              (id, "assetId", category, description, "plannedAmount", "actualAmount", currency, quarter, confidence, "createdAt", "updatedAt")
            VALUES ($1, $2, $3::"BenefitCategory", $4, $5, $6, $7::"Currency", $8, $9::"ValueConfidence", NOW(), NOW())
            "#,
        )
        .bind(&id)
        .bind(&body.asset_id)
        .bind(cat.as_str())
        .bind(body.description.trim())
        .bind(body.planned_amount.unwrap_or(0.0))
        .bind(body.actual_amount.unwrap_or(0.0))
        .bind(cur.as_str())
        .bind(body.quarter.trim())
        .bind(conf.as_str())
        .execute(&state.pool)
        .await?;
    }

    Ok((StatusCode::CREATED, Json(json!({ "ok": true, "id": id }))).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteRoiQuery {
    pub id: String,
    pub item_type: Option<String>,
}

pub async fn delete_roi_item(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<DeleteRoiQuery>,
) -> AppResult<Response> {
    let token = jar.get(SESSION_COOKIE_NAME).map(|c| c.value());
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::RoiWrite),
    )
    .await?;

    if q.item_type.as_deref() == Some("COST") {
        sqlx::query(r#"DELETE FROM "CostItem" WHERE id = $1"#)
            .bind(&q.id)
            .execute(&state.pool)
            .await?;
    } else {
        sqlx::query(r#"DELETE FROM "BenefitItem" WHERE id = $1"#)
            .bind(&q.id)
            .execute(&state.pool)
            .await?;
    }

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn export_board_pack_pdf(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<Response> {
    let token = jar.get(SESSION_COOKIE_NAME).map(|c| c.value());
    let _session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;

    let org_name: (String,) = sqlx::query_as(r#"SELECT name FROM "Organisation" LIMIT 1"#)
        .fetch_optional(&state.pool)
        .await?
        .unwrap_or_else(|| ("Meridian Enterprise Group".to_string(),));

    let assets: Vec<(String, String, bool)> = sqlx::query_as(
        r#"SELECT "lifecycleStage"::text, "autonomyLevel"::text, "isAgent" FROM "AIAsset""#,
    )
    .fetch_all(&state.pool)
    .await?;

    let mut lifecycle_counts: HashMap<String, usize> = HashMap::new();
    let mut autonomy_counts: HashMap<String, usize> = HashMap::new();
    let mut agent_assets = 0usize;
    for (ls, au, is_ag) in &assets {
        *lifecycle_counts.entry(ls.clone()).or_insert(0) += 1;
        *autonomy_counts.entry(au.clone()).or_insert(0) += 1;
        if *is_ag {
            agent_assets += 1;
        }
    }

    let avg_frame: (Option<f64>,) =
        sqlx::query_as(r#"SELECT AVG("overallScore") FROM "FrameAssessment""#)
            .fetch_one(&state.pool)
            .await?;

    let aaef_rows: Vec<(String,)> = sqlx::query_as(
        r#"
        SELECT p.code::text
        FROM "AaefAppraisal" ap
        JOIN "PerformanceProfile" p ON p.id = COALESCE(ap."overrideProfileId", ap."assignedProfileId")
        WHERE ap.status::text = 'COMPLETED'
        "#,
    )
    .fetch_all(&state.pool)
    .await?;
    let mut aaef_distribution: HashMap<String, usize> = HashMap::new();
    for (code,) in aaef_rows {
        *aaef_distribution.entry(code).or_insert(0) += 1;
    }

    let cost_rows: Vec<(f64, String, String)> =
        sqlx::query_as(r#"SELECT amount, currency::text, quarter FROM "CostItem""#)
            .fetch_all(&state.pool)
            .await?;
    let benefit_rows: Vec<(f64, f64, String, String, String)> = sqlx::query_as(
        r#"SELECT "plannedAmount", "actualAmount", currency::text, quarter, confidence::text FROM "BenefitItem""#,
    )
    .fetch_all(&state.pool)
    .await?;
    let risk_rows: Vec<(String, String, String, i32, i32, Option<f64>, String)> = sqlx::query_as(
        r#"
        SELECT r."riskCode", r.title, a."assetCode", r."residualLikelihood", r."residualImpact", r."financialExposure", r.status::text
        FROM "Risk" r
        JOIN "AIAsset" a ON a.id = r."assetId"
        WHERE r.status::text <> 'CLOSED'
        ORDER BY (r."residualLikelihood" * r."residualImpact") DESC
        "#,
    )
    .fetch_all(&state.pool)
    .await?;

    let roi = calculate_generic_roi(
        &cost_rows
            .iter()
            .map(|r| CostEntryInput {
                amount: r.0,
                currency: Currency::from_str_opt(&r.1).unwrap_or(Currency::Sgd),
                quarter: r.2.clone(),
            })
            .collect::<Vec<_>>(),
        &benefit_rows
            .iter()
            .map(|r| BenefitEntryInput {
                planned_amount: r.0,
                actual_amount: r.1,
                currency: Currency::from_str_opt(&r.2).unwrap_or(Currency::Sgd),
                quarter: r.3.clone(),
                confidence: ValueConfidence::from_str_opt(&r.4)
                    .unwrap_or(ValueConfidence::Estimated),
            })
            .collect::<Vec<_>>(),
        &risk_rows
            .iter()
            .map(|r| LinkedRiskExposureInput {
                residual_likelihood: r.3,
                residual_impact: r.4,
                financial_exposure: r.5,
                status: Some(r.6.clone()),
            })
            .collect::<Vec<_>>(),
        Currency::Sgd,
        FinancialConfig::default(),
    );

    let overdue_actions: (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "Action" WHERE status::text <> 'DONE' AND "dueDate" < NOW()"#,
    )
    .fetch_one(&state.pool)
    .await?;

    let top_risks: Vec<BoardPackRiskItem> = risk_rows
        .iter()
        .map(|r| {
            let score = r.3 * r.4;
            BoardPackRiskItem {
                code: r.0.clone(),
                title: r.1.clone(),
                asset_code: r.2.clone(),
                residual_score: score,
                breached: score > 12,
            }
        })
        .collect();
    let appetite_breach_count = top_risks.iter().filter(|r| r.breached).count();

    let inc_rows: Vec<(String, String, String, String, chrono::DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT i."incidentCode", i.title, a."assetCode", i.severity::text, i."occurredAt"
        FROM "Incident" i
        JOIN "AIAsset" a ON a.id = i."assetId"
        ORDER BY i."occurredAt" DESC
        LIMIT 10
        "#,
    )
    .fetch_all(&state.pool)
    .await?;

    let recent_incidents: Vec<BoardPackIncidentItem> = inc_rows
        .into_iter()
        .map(|i| BoardPackIncidentItem {
            code: i.0,
            title: i.1,
            asset_code: i.2,
            severity: i.3,
            date: i.4.format("%Y-%m-%d").to_string(),
        })
        .collect();

    let pdf_bytes = generate_board_pack_pdf_bytes(&BoardPackData {
        generated_date: Utc::now().format("%Y-%m-%d").to_string(),
        organisation_name: org_name.0,
        filter_summary: "Enterprise Portfolio".to_string(),
        total_assets: assets.len(),
        agent_assets,
        lifecycle_counts,
        autonomy_counts,
        average_frame_score: avg_frame.0.unwrap_or(0.0),
        aaef_distribution,
        total_cost_sgd: roi.total_cost,
        measured_benefit_sgd: roi.measured_benefit,
        assumed_or_estimated_sgd: roi.estimated_benefit + roi.assumed_benefit,
        net_benefit_sgd: roi.net_benefit,
        roi_percent: roi.roi_percent,
        value_at_risk_sgd: roi.value_at_risk,
        risk_adjusted_roi_percent: roi.risk_adjusted_roi_percent,
        appetite_breach_count,
        overdue_actions_count: overdue_actions.0 as usize,
        top_risks,
        recent_incidents,
    });

    Ok((
        [
            (header::CONTENT_TYPE, "application/pdf"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"aegis-board-pack.pdf\"",
            ),
        ],
        pdf_bytes,
    )
        .into_response())
}
