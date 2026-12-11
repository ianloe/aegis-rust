use axum::{
    Json,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

use crate::{
    audit::{AuditInput, append_audit_in_tx},
    auth::{
        session::require_api_session,
        telemetry_key::{authenticate_telemetry_or_session, is_asset_allowed_for_key},
    },
    csv_util::{parse_csv, to_csv},
    error::{AppError, AppResult},
    models::{
        AssetType, AutonomyLevel, Currency, DataSensitivity, LifecycleStage, RoleCode,
        RuntimeGateStatus, SourcingType,
    },
    rbac::{Permission, ensure_asset_read, ensure_asset_write, load_asset_scope},
    state::AppState,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetsQuery {
    pub search: Option<String>,
    pub business_unit_id: Option<String>,
    pub country: Option<String>,
    pub lifecycle_stage: Option<String>,
    pub is_agent: Option<String>,
}

#[derive(sqlx::FromRow)]
struct AssetListRow {
    id: String,
    asset_code: String,
    name: String,
    description: String,
    asset_type: String,
    business_unit_id: String,
    country: String,
    owner_id: Option<String>,
    overseer_id: Option<String>,
    escalation_path: Option<String>,
    lifecycle_stage: String,
    autonomy_level: String,
    data_sensitivity: String,
    jurisdictions: Vec<String>,
    sourcing_type: String,
    vendor_name: Option<String>,
    is_agent: bool,
    runtime_gate_status: String,
    runtime_gate_reason: Option<String>,
    quarterly_budget_amount: Option<f64>,
    quarterly_budget_currency: String,
    created_at: DateTime<Utc>,
    bu_code: String,
    bu_name: String,
    owner_name: Option<String>,
    overseer_name: Option<String>,
}

pub async fn list_assets(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<AssetsQuery>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;

    let rows: Vec<AssetListRow> = if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
            r#"
            SELECT a.id, a."assetCode" AS asset_code, a.name, a.description, a."assetType"::text AS asset_type,
                   a."businessUnitId" AS business_unit_id, a.country, a."ownerId" AS owner_id,
                   a."overseerId" AS overseer_id, a."escalationPath" AS escalation_path,
                   a."lifecycleStage"::text AS lifecycle_stage, a."autonomyLevel"::text AS autonomy_level,
                   a."dataSensitivity"::text AS data_sensitivity, a.jurisdictions,
                   a."sourcingType"::text AS sourcing_type, a."vendorName" AS vendor_name, a."isAgent" AS is_agent,
                   a."runtimeGateStatus"::text AS runtime_gate_status, a."runtimeGateReason" AS runtime_gate_reason,
                   a."quarterlyBudgetAmount" AS quarterly_budget_amount,
                   a."quarterlyBudgetCurrency"::text AS quarterly_budget_currency, a."createdAt" AS created_at,
                   bu.code AS bu_code, bu.name AS bu_name, owner.name AS owner_name, overseer.name AS overseer_name
            FROM "AIAsset" a
            JOIN "BusinessUnit" bu ON bu.id = a."businessUnitId"
            LEFT JOIN "User" owner ON owner.id = a."ownerId"
            LEFT JOIN "User" overseer ON overseer.id = a."overseerId"
            WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
            ORDER BY a."assetCode" ASC
            "#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"
            SELECT a.id, a."assetCode" AS asset_code, a.name, a.description, a."assetType"::text AS asset_type,
                   a."businessUnitId" AS business_unit_id, a.country, a."ownerId" AS owner_id,
                   a."overseerId" AS overseer_id, a."escalationPath" AS escalation_path,
                   a."lifecycleStage"::text AS lifecycle_stage, a."autonomyLevel"::text AS autonomy_level,
                   a."dataSensitivity"::text AS data_sensitivity, a.jurisdictions,
                   a."sourcingType"::text AS sourcing_type, a."vendorName" AS vendor_name, a."isAgent" AS is_agent,
                   a."runtimeGateStatus"::text AS runtime_gate_status, a."runtimeGateReason" AS runtime_gate_reason,
                   a."quarterlyBudgetAmount" AS quarterly_budget_amount,
                   a."quarterlyBudgetCurrency"::text AS quarterly_budget_currency, a."createdAt" AS created_at,
                   bu.code AS bu_code, bu.name AS bu_name, owner.name AS owner_name, overseer.name AS overseer_name
            FROM "AIAsset" a
            JOIN "BusinessUnit" bu ON bu.id = a."businessUnitId"
            LEFT JOIN "User" owner ON owner.id = a."ownerId"
            LEFT JOIN "User" overseer ON overseer.id = a."overseerId"
            ORDER BY a."assetCode" ASC
            "#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let filtered: Vec<_> = rows
        .into_iter()
        .filter(|r| {
            if let Some(ref bu) = q.business_unit_id
                && !bu.is_empty()
                && &r.business_unit_id != bu
            {
                return false;
            }
            if let Some(ref country) = q.country
                && !country.is_empty()
                && &r.country != country
            {
                return false;
            }
            if let Some(ref stage) = q.lifecycle_stage
                && !stage.is_empty()
                && &r.lifecycle_stage != stage
            {
                return false;
            }
            if let Some(ref is_ag) = q.is_agent {
                if is_ag == "true" && !r.is_agent {
                    return false;
                }
                if is_ag == "false" && r.is_agent {
                    return false;
                }
            }
            if let Some(ref s) = q.search {
                let s_low = s.trim().to_lowercase();
                if !s_low.is_empty()
                    && !r.asset_code.to_lowercase().contains(&s_low)
                    && !r.name.to_lowercase().contains(&s_low)
                    && !r.description.to_lowercase().contains(&s_low)
                {
                    return false;
                }
            }
            true
        })
        .map(|r| {
            json!({
                "id": r.id,
                "assetCode": r.asset_code,
                "name": r.name,
                "description": r.description,
                "assetType": r.asset_type,
                "businessUnitId": r.business_unit_id,
                "country": r.country,
                "ownerId": r.owner_id,
                "overseerId": r.overseer_id,
                "escalationPath": r.escalation_path,
                "lifecycleStage": r.lifecycle_stage,
                "autonomyLevel": r.autonomy_level,
                "dataSensitivity": r.data_sensitivity,
                "jurisdictions": r.jurisdictions,
                "sourcingType": r.sourcing_type,
                "vendorName": r.vendor_name,
                "isAgent": r.is_agent,
                "runtimeGateStatus": r.runtime_gate_status,
                "runtimeGateReason": r.runtime_gate_reason,
                "quarterlyBudgetAmount": r.quarterly_budget_amount,
                "quarterlyBudgetCurrency": r.quarterly_budget_currency,
                "createdAt": r.created_at,
                "businessUnit": { "code": r.bu_code, "name": r.bu_name },
                "owner": r.owner_name.map(|n| json!({ "name": n })),
                "overseer": r.overseer_name.map(|n| json!({ "name": n })),
            })
        })
        .collect();

    Ok(Json(json!({ "assets": filtered })).into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAssetBody {
    pub asset_code: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub asset_type: Option<String>,
    pub business_unit_id: Option<String>,
    pub country: Option<String>,
    pub owner_id: Option<String>,
    pub overseer_id: Option<String>,
    pub escalation_path: Option<String>,
    pub lifecycle_stage: Option<String>,
    pub autonomy_level: Option<String>,
    pub data_sensitivity: Option<String>,
    pub jurisdictions: Option<Vec<String>>,
    pub sourcing_type: Option<String>,
    pub vendor_name: Option<String>,
    pub is_agent: Option<bool>,
    pub quarterly_budget_amount: Option<f64>,
    pub quarterly_budget_currency: Option<String>,
}

async fn generate_unique_asset_code(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> AppResult<String> {
    for attempt in 0..10 {
        let code = if attempt == 0 {
            let num = (Utc::now().timestamp_millis() % 9000) + 1000;
            format!("AI-{num}")
        } else {
            let raw = uuid::Uuid::new_v4().simple().to_string();
            format!("AI-{}", raw[..6].to_uppercase())
        };
        let exists: (bool,) =
            sqlx::query_as(r#"SELECT EXISTS(SELECT 1 FROM "AIAsset" WHERE "assetCode" = $1)"#)
                .bind(&code)
                .fetch_one(&mut **tx)
                .await?;
        if !exists.0 {
            return Ok(code);
        }
    }
    Ok(format!(
        "AI-{}",
        uuid::Uuid::new_v4().simple().to_string()[..8].to_uppercase()
    ))
}

pub async fn create_asset(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CreateAssetBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsWrite),
    )
    .await?;

    if body.name.trim().is_empty() {
        return Err(AppError::BadRequest("Asset name is required.".to_string()));
    }

    let bu_id = if let Some(bu) = body.business_unit_id.filter(|s| !s.is_empty()) {
        if session.role == RoleCode::AssetOwner
            && session.business_unit_id.as_deref() != Some(bu.as_str())
        {
            return Err(AppError::Forbidden(
                "Asset Owners may only create assets in their assigned business unit.".to_string(),
            ));
        }
        bu
    } else if let Some(ref sbu) = session.business_unit_id {
        sbu.clone()
    } else {
        let first_bu: Option<(String,)> =
            sqlx::query_as(r#"SELECT id FROM "BusinessUnit" LIMIT 1"#)
                .fetch_optional(&state.pool)
                .await?;
        first_bu
            .map(|r| r.0)
            .ok_or_else(|| AppError::BadRequest("No business unit configured.".to_string()))?
    };

    let asset_code = body
        .asset_code
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            let num = (Utc::now().timestamp_millis() % 9000) + 1000;
            format!("AI-{num}")
        });

    let asset_type = body
        .asset_type
        .as_deref()
        .and_then(AssetType::from_str_opt)
        .unwrap_or(AssetType::Copilot);
    let lifecycle_stage = if session.role == RoleCode::Admin {
        body.lifecycle_stage
            .as_deref()
            .and_then(LifecycleStage::from_str_opt)
            .unwrap_or(LifecycleStage::Idea)
    } else {
        LifecycleStage::Idea
    };
    let autonomy_level = if session.role == RoleCode::Admin {
        body.autonomy_level
            .as_deref()
            .and_then(AutonomyLevel::from_str_opt)
            .unwrap_or(AutonomyLevel::Assistive)
    } else {
        AutonomyLevel::Assistive
    };
    if !matches!(session.role, RoleCode::Admin | RoleCode::GovernanceOffice)
        && (body.quarterly_budget_amount.is_some() || body.quarterly_budget_currency.is_some())
    {
        return Err(AppError::Forbidden(
            "Only Admin or Governance Office may set asset budgets.".to_string(),
        ));
    }
    let data_sensitivity = body
        .data_sensitivity
        .as_deref()
        .and_then(DataSensitivity::from_str_opt)
        .unwrap_or(DataSensitivity::Internal);
    let sourcing_type = body
        .sourcing_type
        .as_deref()
        .and_then(SourcingType::from_str_opt)
        .unwrap_or(SourcingType::InHouse);
    let budget_currency = body
        .quarterly_budget_currency
        .as_deref()
        .and_then(Currency::from_str_opt)
        .unwrap_or(Currency::Sgd);

    let id = uuid::Uuid::new_v4().to_string();
    let is_agent = body
        .is_agent
        .unwrap_or(asset_type == AssetType::AutonomousAgent);
    let owner_id = body.owner_id.or_else(|| {
        if session.role == RoleCode::AssetOwner {
            Some(session.id.clone())
        } else {
            None
        }
    });

    let asset_name = body.name.trim().to_string();
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        INSERT INTO "AIAsset"
          (id, "assetCode", name, description, "assetType", "businessUnitId", country,
           "ownerId", "overseerId", "escalationPath", "lifecycleStage", "autonomyLevel",
           "dataSensitivity", jurisdictions, "sourcingType", "vendorName", "isAgent",
           "quarterlyBudgetAmount", "quarterlyBudgetCurrency", "createdAt", "updatedAt")
        VALUES ($1, $2, $3, $4, $5::"AssetType", $6, $7, $8, $9, $10,
                $11::"LifecycleStage", $12::"AutonomyLevel", $13::"DataSensitivity",
                $14, $15::"SourcingType", $16, $17, $18, $19::"Currency", NOW(), NOW())
        "#,
    )
    .bind(&id)
    .bind(&asset_code)
    .bind(&asset_name)
    .bind(body.description.unwrap_or_default().trim())
    .bind(asset_type.as_str())
    .bind(&bu_id)
    .bind(body.country.unwrap_or_else(|| "Singapore".to_string()))
    .bind(&owner_id)
    .bind(&body.overseer_id)
    .bind(&body.escalation_path)
    .bind(lifecycle_stage.as_str())
    .bind(autonomy_level.as_str())
    .bind(data_sensitivity.as_str())
    .bind(body.jurisdictions.unwrap_or_default())
    .bind(sourcing_type.as_str())
    .bind(&body.vendor_name)
    .bind(is_agent)
    .bind(body.quarterly_budget_amount)
    .bind(budget_currency.as_str())
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "ASSET_CREATED".to_string(),
            entity_type: "AI_ASSET".to_string(),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(json!({ "assetCode": asset_code, "name": asset_name })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((
        axum::http::StatusCode::CREATED,
        Json(json!({ "asset": { "id": id, "assetCode": asset_code, "name": body.name } })),
    )
        .into_response())
}

#[derive(sqlx::FromRow)]
struct AssetDetailRow {
    id: String,
    asset_code: String,
    name: String,
    description: String,
    asset_type: String,
    business_unit_id: String,
    country: String,
    owner_id: Option<String>,
    overseer_id: Option<String>,
    escalation_path: Option<String>,
    lifecycle_stage: String,
    autonomy_level: String,
    data_sensitivity: String,
    jurisdictions: Vec<String>,
    sourcing_type: String,
    vendor_name: Option<String>,
    is_agent: bool,
    runtime_gate_status: String,
    runtime_gate_reason: Option<String>,
    quarterly_budget_amount: Option<f64>,
    quarterly_budget_currency: String,
}

pub async fn get_asset(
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

    let scope = load_asset_scope(&state.pool, &id).await?;
    ensure_asset_read(&session, &scope)?;

    let r: AssetDetailRow = sqlx::query_as(
        r#"
        SELECT id, "assetCode" AS asset_code, name, description, "assetType"::text AS asset_type,
               "businessUnitId" AS business_unit_id, country, "ownerId" AS owner_id,
               "overseerId" AS overseer_id, "escalationPath" AS escalation_path,
               "lifecycleStage"::text AS lifecycle_stage, "autonomyLevel"::text AS autonomy_level,
               "dataSensitivity"::text AS data_sensitivity, jurisdictions,
               "sourcingType"::text AS sourcing_type, "vendorName" AS vendor_name, "isAgent" AS is_agent,
               "runtimeGateStatus"::text AS runtime_gate_status, "runtimeGateReason" AS runtime_gate_reason,
               "quarterlyBudgetAmount" AS quarterly_budget_amount,
               "quarterlyBudgetCurrency"::text AS quarterly_budget_currency
        FROM "AIAsset"
        WHERE id = $1
        "#,
    )
    .bind(&scope.id)
    .fetch_one(&state.pool)
    .await?;

    Ok(Json(json!({
        "asset": {
            "id": r.id,
            "assetCode": r.asset_code,
            "name": r.name,
            "description": r.description,
            "assetType": r.asset_type,
            "businessUnitId": r.business_unit_id,
            "country": r.country,
            "ownerId": r.owner_id,
            "overseerId": r.overseer_id,
            "escalationPath": r.escalation_path,
            "lifecycleStage": r.lifecycle_stage,
            "autonomyLevel": r.autonomy_level,
            "dataSensitivity": r.data_sensitivity,
            "jurisdictions": r.jurisdictions,
            "sourcingType": r.sourcing_type,
            "vendorName": r.vendor_name,
            "isAgent": r.is_agent,
            "runtimeGateStatus": r.runtime_gate_status,
            "runtimeGateReason": r.runtime_gate_reason,
            "quarterlyBudgetAmount": r.quarterly_budget_amount,
            "quarterlyBudgetCurrency": r.quarterly_budget_currency,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAssetBody {
    pub name: Option<String>,
    pub description: Option<String>,
    pub asset_type: Option<String>,
    pub business_unit_id: Option<String>,
    pub country: Option<String>,
    pub owner_id: Option<String>,
    pub overseer_id: Option<String>,
    pub escalation_path: Option<String>,
    pub lifecycle_stage: Option<String>,
    pub autonomy_level: Option<String>,
    pub data_sensitivity: Option<String>,
    pub sourcing_type: Option<String>,
    pub vendor_name: Option<String>,
    pub is_agent: Option<bool>,
    pub quarterly_budget_amount: Option<f64>,
    pub quarterly_budget_currency: Option<String>,
    pub reason: Option<String>,
}

pub async fn update_asset(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<String>,
    Json(body): Json<UpdateAssetBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsWrite),
    )
    .await?;

    let scope = load_asset_scope(&state.pool, &id).await?;
    ensure_asset_write(&session, &scope)?;
    let asset_id = scope.id;

    let mut tx = state.pool.begin().await?;
    let before: Option<(String, String, String, bool, String, String, Option<String>, Option<String>)> = sqlx::query_as(
        r#"SELECT name, "lifecycleStage"::text, "autonomyLevel"::text, "isAgent", "dataSensitivity"::text, "businessUnitId", "ownerId", "overseerId" FROM "AIAsset" WHERE id = $1 FOR UPDATE"#,
    )
    .bind(&asset_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((
        prev_name,
        prev_stage,
        prev_aut,
        prev_is_agent,
        prev_sens,
        prev_bu_id,
        prev_owner_id,
        prev_overseer_id,
    )) = before
    else {
        return Err(AppError::NotFound("AI asset not found.".to_string()));
    };

    if session.role == RoleCode::AssetOwner
        && (body.is_agent.is_some_and(|v| v != prev_is_agent)
            || body
                .data_sensitivity
                .as_deref()
                .is_some_and(|v| v != prev_sens)
            || body
                .business_unit_id
                .as_deref()
                .is_some_and(|v| v != prev_bu_id)
            || body
                .owner_id
                .as_ref()
                .is_some_and(|v| Some(v) != prev_owner_id.as_ref())
            || body
                .overseer_id
                .as_ref()
                .is_some_and(|v| Some(v) != prev_overseer_id.as_ref()))
    {
        return Err(AppError::Forbidden(
            "Governance Office or Administrator approval is required to change isAgent, dataSensitivity, businessUnit, owner, or overseer.".to_string(),
        ));
    }

    if let Some(ref name) = body.name {
        sqlx::query(r#"UPDATE "AIAsset" SET name = $1, "updatedAt" = NOW() WHERE id = $2"#)
            .bind(name.trim())
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(ref desc) = body.description {
        sqlx::query(r#"UPDATE "AIAsset" SET description = $1, "updatedAt" = NOW() WHERE id = $2"#)
            .bind(desc.trim())
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(at) = body.asset_type.as_deref().and_then(AssetType::from_str_opt) {
        sqlx::query(r#"UPDATE "AIAsset" SET "assetType" = $1::"AssetType", "updatedAt" = NOW() WHERE id = $2"#)
            .bind(at.as_str())
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(ref bu_id) = body.business_unit_id
        && !bu_id.trim().is_empty()
    {
        sqlx::query(
            r#"UPDATE "AIAsset" SET "businessUnitId" = $1, "updatedAt" = NOW() WHERE id = $2"#,
        )
        .bind(bu_id.trim())
        .bind(&asset_id)
        .execute(&mut *tx)
        .await?;
    }
    if let Some(ref country) = body.country
        && !country.trim().is_empty()
    {
        sqlx::query(r#"UPDATE "AIAsset" SET country = $1, "updatedAt" = NOW() WHERE id = $2"#)
            .bind(country.trim())
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(ref owner_id) = body.owner_id {
        let val = if owner_id.trim().is_empty() {
            None
        } else {
            Some(owner_id.trim())
        };
        sqlx::query(r#"UPDATE "AIAsset" SET "ownerId" = $1, "rolesLastReviewedAt" = NOW(), "updatedAt" = NOW() WHERE id = $2"#)
            .bind(val)
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(ref overseer_id) = body.overseer_id {
        let val = if overseer_id.trim().is_empty() {
            None
        } else {
            Some(overseer_id.trim())
        };
        sqlx::query(r#"UPDATE "AIAsset" SET "overseerId" = $1, "rolesLastReviewedAt" = NOW(), "updatedAt" = NOW() WHERE id = $2"#)
            .bind(val)
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(ds) = body
        .data_sensitivity
        .as_deref()
        .and_then(DataSensitivity::from_str_opt)
    {
        sqlx::query(r#"UPDATE "AIAsset" SET "dataSensitivity" = $1::"DataSensitivity", "updatedAt" = NOW() WHERE id = $2"#)
            .bind(ds.as_str())
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(st) = body
        .sourcing_type
        .as_deref()
        .and_then(SourcingType::from_str_opt)
    {
        sqlx::query(r#"UPDATE "AIAsset" SET "sourcingType" = $1::"SourcingType", "updatedAt" = NOW() WHERE id = $2"#)
            .bind(st.as_str())
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(ref vendor) = body.vendor_name {
        let val = if vendor.trim().is_empty() {
            None
        } else {
            Some(vendor.trim())
        };
        sqlx::query(r#"UPDATE "AIAsset" SET "vendorName" = $1, "updatedAt" = NOW() WHERE id = $2"#)
            .bind(val)
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(is_agent) = body.is_agent {
        sqlx::query(r#"UPDATE "AIAsset" SET "isAgent" = $1, "updatedAt" = NOW() WHERE id = $2"#)
            .bind(is_agent)
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    let next_stage = body
        .lifecycle_stage
        .as_deref()
        .and_then(LifecycleStage::from_str_opt);
    let next_aut = body
        .autonomy_level
        .as_deref()
        .and_then(AutonomyLevel::from_str_opt);
    let stage_changed = next_stage.is_some_and(|s| s.as_str() != prev_stage);
    let aut_changed = next_aut.is_some_and(|a| a.as_str() != prev_aut);
    let override_reason = body
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(ToString::to_string);
    if (stage_changed || aut_changed)
        && (session.role != RoleCode::Admin || override_reason.is_none())
    {
        return Err(AppError::Conflict(
            "Lifecycle stage and autonomy level change only through an approved stage gate."
                .to_string(),
        ));
    }
    if (body.quarterly_budget_amount.is_some() || body.quarterly_budget_currency.is_some())
        && !matches!(session.role, RoleCode::Admin | RoleCode::GovernanceOffice)
    {
        return Err(AppError::Forbidden(
            "Only Admin or Governance Office may change asset budgets.".to_string(),
        ));
    }

    if let Some(stage) = next_stage {
        sqlx::query(r#"UPDATE "AIAsset" SET "lifecycleStage" = $1::"LifecycleStage", "updatedAt" = NOW() WHERE id = $2"#)
            .bind(stage.as_str())
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(aut) = next_aut {
        sqlx::query(r#"UPDATE "AIAsset" SET "autonomyLevel" = $1::"AutonomyLevel", "updatedAt" = NOW() WHERE id = $2"#)
            .bind(aut.as_str())
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(ref esc) = body.escalation_path {
        sqlx::query(r#"UPDATE "AIAsset" SET "escalationPath" = $1, "rolesLastReviewedAt" = NOW(), "updatedAt" = NOW() WHERE id = $2"#)
            .bind(esc.trim())
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(budget) = body.quarterly_budget_amount {
        sqlx::query(r#"UPDATE "AIAsset" SET "quarterlyBudgetAmount" = $1, "updatedAt" = NOW() WHERE id = $2"#)
            .bind(budget)
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(curr) = body
        .quarterly_budget_currency
        .as_deref()
        .and_then(Currency::from_str_opt)
    {
        sqlx::query(r#"UPDATE "AIAsset" SET "quarterlyBudgetCurrency" = $1::"Currency", "updatedAt" = NOW() WHERE id = $2"#)
            .bind(curr.as_str())
            .bind(&asset_id)
            .execute(&mut *tx)
            .await?;
    }

    let audit_action = if stage_changed || aut_changed {
        "ASSET_STAGE_OVERRIDE"
    } else {
        "ASSET_UPDATED"
    };
    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: audit_action.to_string(),
            entity_type: "AI_ASSET".to_string(),
            entity_id: asset_id.clone(),
            before_state: Some(json!({
                "name": prev_name,
                "lifecycleStage": prev_stage,
                "autonomyLevel": prev_aut,
            })),
            after_state: Some(json!({
                "name": body.name.as_deref().map(str::trim).unwrap_or(&prev_name),
                "lifecycleStage": next_stage.map(|s| s.as_str()).unwrap_or(&prev_stage),
                "autonomyLevel": next_aut.map(|a| a.as_str()).unwrap_or(&prev_aut),
                "reason": override_reason,
            })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true, "id": asset_id })).into_response())
}

pub async fn delete_asset(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<String>,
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
    let before: Option<(String, String)> =
        sqlx::query_as(r#"SELECT "assetCode", name FROM "AIAsset" WHERE id = $1 FOR UPDATE"#)
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((asset_code, name)) = before else {
        return Err(AppError::NotFound("AI asset not found.".to_string()));
    };

    sqlx::query(r#"DELETE FROM "AIAsset" WHERE id = $1"#)
        .bind(&id)
        .execute(&mut *tx)
        .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "ASSET_DELETED".to_string(),
            entity_type: "AI_ASSET".to_string(),
            entity_id: id.clone(),
            before_state: Some(json!({ "assetCode": asset_code, "name": name })),
            after_state: None,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}

pub async fn get_asset_gate(
    State(state): State<AppState>,
    peer: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let session_token = crate::auth::session::extract_session_token(&jar);

    let auth = authenticate_telemetry_or_session(
        &state.pool,
        &state.config,
        &headers,
        peer.map(|c| c.0.0),
        session_token,
        Permission::AssetsRead,
        None,
        "gate:read",
    )
    .await?;

    let asset: Option<(String, String, String, String, Option<String>)> = sqlx::query_as(
        r#"
        SELECT id, "assetCode", name, "runtimeGateStatus"::text, "runtimeGateReason"
        FROM "AIAsset"
        WHERE id = $1 OR "assetCode" = $1
        "#,
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?;

    let Some((asset_id, asset_code, name, gate_status, gate_reason)) = asset else {
        return Err(AppError::NotFound("AI asset not found.".to_string()));
    };

    if auth.key_id.is_some() && !is_asset_allowed_for_key(&auth.allowed_asset_codes, &asset_code) {
        return Err(AppError::NotFound("AI asset not found.".to_string()));
    }

    if let Some(role) = auth.session_role
        && role == RoleCode::AssetOwner
    {
        let scope = load_asset_scope(&state.pool, &asset_id).await?;
        let sess_view = crate::auth::session::SessionUser {
            id: auth.actor_id,
            email: auth.actor_email,
            name: String::new(),
            role,
            business_unit_id: auth.session_business_unit_id,
            session_version: 1,
            must_change_password: false,
            sid: String::new(),
        };
        ensure_asset_read(&sess_view, &scope)?;
    }

    Ok(Json(json!({
        "assetId": asset_id,
        "assetCode": asset_code,
        "name": name,
        "gateStatus": gate_status,
        "allowed": gate_status == "ALLOW",
        "reason": gate_reason,
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchGateBody {
    pub runtime_gate_status: String,
    pub runtime_gate_reason: Option<String>,
}

pub async fn patch_asset_gate(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<String>,
    Json(body): Json<PatchGateBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsWrite),
    )
    .await?;

    let scope = load_asset_scope(&state.pool, &id).await?;
    ensure_asset_write(&session, &scope)?;

    let next_gate = RuntimeGateStatus::from_str_opt(&body.runtime_gate_status)
        .ok_or_else(|| AppError::BadRequest("Invalid runtimeGateStatus.".to_string()))?;

    let prev_gate = RuntimeGateStatus::from_str_opt(&scope.runtime_gate_status)
        .unwrap_or(RuntimeGateStatus::Allow);

    let is_relaxing = matches!(
        (prev_gate, next_gate),
        (
            RuntimeGateStatus::Suspended,
            RuntimeGateStatus::Allow | RuntimeGateStatus::Restricted
        ) | (RuntimeGateStatus::Restricted, RuntimeGateStatus::Allow)
    );

    if is_relaxing && !matches!(session.role, RoleCode::Admin | RoleCode::GovernanceOffice) {
        return Err(AppError::Forbidden(
            "Only Administrators or Governance Office may relax a restricted or suspended runtime gate.".to_string(),
        ));
    }

    let mut tx = state.pool.begin().await?;
    sqlx::query(
        r#"
        UPDATE "AIAsset"
        SET "runtimeGateStatus" = $1::"RuntimeGateStatus",
            "runtimeGateReason" = $2,
            "updatedAt" = NOW()
        WHERE id = $3
        "#,
    )
    .bind(next_gate.as_str())
    .bind(&body.runtime_gate_reason)
    .bind(&scope.id)
    .execute(&mut *tx)
    .await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "RUNTIME_GATE_UPDATED".to_string(),
            entity_type: "AI_ASSET".to_string(),
            entity_id: scope.id,
            before_state: Some(json!({ "runtimeGateStatus": prev_gate.as_str() })),
            after_state: Some(
                json!({ "runtimeGateStatus": next_gate.as_str(), "reason": body.runtime_gate_reason }),
            ),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true, "runtimeGateStatus": next_gate.as_str() })).into_response())
}

pub async fn export_assets_csv(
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

    let rows: Vec<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        bool,
    )> = if session.role == RoleCode::AssetOwner {
        sqlx::query_as(
            r#"
            SELECT a."assetCode", a.name, a."assetType"::text, bu.code, a.country,
                   a."lifecycleStage"::text, a."autonomyLevel"::text, a."dataSensitivity"::text,
                   a."isAgent"
            FROM "AIAsset" a
            JOIN "BusinessUnit" bu ON bu.id = a."businessUnitId"
            WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))
            ORDER BY a."assetCode" ASC
            "#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"
            SELECT a."assetCode", a.name, a."assetType"::text, bu.code, a.country,
                   a."lifecycleStage"::text, a."autonomyLevel"::text, a."dataSensitivity"::text,
                   a."isAgent"
            FROM "AIAsset" a
            JOIN "BusinessUnit" bu ON bu.id = a."businessUnitId"
            ORDER BY a."assetCode" ASC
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
                r.4,
                r.5,
                r.6,
                r.7,
                if r.8 { "true" } else { "false" }.to_string(),
            ]
        })
        .collect();

    let csv_text = to_csv(
        &[
            "assetCode",
            "name",
            "assetType",
            "businessUnitCode",
            "country",
            "lifecycleStage",
            "autonomyLevel",
            "dataSensitivity",
            "isAgent",
        ],
        &csv_rows,
    );

    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"aegis-assets.csv\"",
            ),
        ],
        csv_text,
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct CsvImportBody {
    pub csv: String,
}

pub async fn import_assets_csv(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<CsvImportBody>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsWrite),
    )
    .await?;

    let parsed = parse_csv(&body.csv);
    if parsed.rows.len() > 500 {
        return Err(AppError::BadRequest(
            "CSV import is limited to 500 rows per request.".to_string(),
        ));
    }

    let is_owner = session.role == RoleCode::AssetOwner;
    if is_owner && session.business_unit_id.is_none() {
        return Err(AppError::Forbidden(
            "Asset Owners must be assigned to a business unit to import assets.".to_string(),
        ));
    }

    let mut imported = 0usize;
    let mut errors: Vec<String> = Vec::new();
    let mut tx = state.pool.begin().await?;

    for (idx, row) in parsed.rows.into_iter().enumerate() {
        let row_num = idx + 1;
        let Some(name) = row.get("name").map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            errors.push(format!("Row {row_num}: missing asset name."));
            continue;
        };

        let explicit_code = row
            .get("assetCode")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let asset_type = row
            .get("assetType")
            .and_then(|s| AssetType::from_str_opt(s))
            .unwrap_or(AssetType::Copilot);
        let stage = if session.role == RoleCode::Admin {
            row.get("lifecycleStage")
                .and_then(|s| LifecycleStage::from_str_opt(s))
                .unwrap_or(LifecycleStage::Idea)
        } else {
            LifecycleStage::Idea
        };
        let autonomy = if session.role == RoleCode::Admin {
            row.get("autonomyLevel")
                .and_then(|s| AutonomyLevel::from_str_opt(s))
                .unwrap_or(AutonomyLevel::Assistive)
        } else {
            AutonomyLevel::Assistive
        };
        let country = row
            .get("country")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Singapore".to_string());
        let is_agent = row.get("isAgent").map(|s| s == "true").unwrap_or(false);

        if let Some(ref code) = explicit_code {
            let existing: Option<(String,)> =
                sqlx::query_as(r#"SELECT id FROM "AIAsset" WHERE "assetCode" = $1 FOR UPDATE"#)
                    .bind(code)
                    .fetch_optional(&mut *tx)
                    .await?;

            if let Some((existing_id,)) = existing {
                let scope = load_asset_scope(&state.pool, &existing_id).await?;
                if let Err(err) = ensure_asset_write(&session, &scope) {
                    errors.push(format!("Row {row_num} ({code}): {err}"));
                    continue;
                }
                sqlx::query(
                    r#"
                    UPDATE "AIAsset"
                    SET name = $1, description = $2, "assetType" = $3::"AssetType",
                        country = $4, "isAgent" = $5, "updatedAt" = NOW()
                    WHERE id = $6
                    "#,
                )
                .bind(name)
                .bind(row.get("description").cloned().unwrap_or_default())
                .bind(asset_type.as_str())
                .bind(&country)
                .bind(is_agent)
                .bind(&existing_id)
                .execute(&mut *tx)
                .await?;
                imported += 1;
                continue;
            }
        }

        let bu_id = if is_owner {
            session.business_unit_id.clone().unwrap_or_default()
        } else if let Some(col_bu) = row
            .get("businessUnitId")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let valid_bu: Option<(String,)> =
                sqlx::query_as(r#"SELECT id FROM "BusinessUnit" WHERE id = $1"#)
                    .bind(col_bu)
                    .fetch_optional(&mut *tx)
                    .await?;
            let Some((valid_id,)) = valid_bu else {
                errors.push(format!(
                    "Row {row_num}: invalid businessUnitId \"{col_bu}\"."
                ));
                continue;
            };
            valid_id
        } else if let Some(ref sbu) = session.business_unit_id {
            sbu.clone()
        } else {
            errors.push(format!("Row {row_num}: businessUnitId is required."));
            continue;
        };

        let code = match explicit_code {
            Some(c) => c,
            None => generate_unique_asset_code(&mut tx).await?,
        };
        let owner_id = if is_owner {
            Some(session.id.clone())
        } else {
            None
        };

        sqlx::query(
            r#"
            INSERT INTO "AIAsset"
              (id, "assetCode", name, description, "assetType", "businessUnitId", country,
               "ownerId", "lifecycleStage", "autonomyLevel", "isAgent", "createdAt", "updatedAt")
            VALUES ($1, $2, $3, $4, $5::"AssetType", $6, $7, $8, $9::"LifecycleStage", $10::"AutonomyLevel", $11, NOW(), NOW())
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&code)
        .bind(name)
        .bind(row.get("description").cloned().unwrap_or_default())
        .bind(asset_type.as_str())
        .bind(&bu_id)
        .bind(&country)
        .bind(&owner_id)
        .bind(stage.as_str())
        .bind(autonomy.as_str())
        .bind(is_agent)
        .execute(&mut *tx)
        .await?;

        imported += 1;
    }

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: "ASSETS_IMPORTED".to_string(),
            entity_type: "AI_ASSET".to_string(),
            entity_id: "BULK".to_string(),
            before_state: None,
            after_state: Some(json!({ "imported": imported, "errorCount": errors.len() })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true, "imported": imported, "errors": errors })).into_response())
}
