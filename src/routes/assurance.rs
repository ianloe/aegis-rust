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
    audit::{AuditInput, append_audit_in_tx},
    auth::session::require_api_session,
    error::{AppError, AppResult},
    models::{
        BomComponentType, DataSensitivity, DataSourceType, EvalType, ExceptionStatus,
        McpToolRiskTier, RoleCode,
    },
    rbac::{Permission, check_maker_checker, ensure_asset_write, load_asset_scope},
    state::AppState,
};

pub async fn get_assurance(State(state): State<AppState>, jar: CookieJar) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsRead),
    )
    .await?;

    let is_owner = session.role == RoleCode::AssetOwner;

    let bom: Vec<(String, String, String, String, String, Option<String>, bool)> = if is_owner {
        sqlx::query_as(
            r#"SELECT b.id, b."assetId", b."componentType"::text, b.name, b.version, b.provider, b."isApproved" FROM "AiBomComponent" b JOIN "AIAsset" a ON a.id = b."assetId" WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2)) ORDER BY b."createdAt" DESC"#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"SELECT id, "assetId", "componentType"::text, name, version, provider, "isApproved" FROM "AiBomComponent" ORDER BY "createdAt" DESC"#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let data_sources: Vec<(String, String, String, String, String, bool, Option<String>)> =
        if is_owner {
            sqlx::query_as(
                r#"SELECT d.id, d."assetId", d."sourceName", d."sourceType"::text, d.classification::text, d."piiIncluded", d."retentionPolicy" FROM "DataSourceLink" d JOIN "AIAsset" a ON a.id = d."assetId" WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2)) ORDER BY d."createdAt" DESC"#,
            )
            .bind(&session.id)
            .bind(&session.business_unit_id)
            .fetch_all(&state.pool)
            .await?
        } else {
            sqlx::query_as(
                r#"SELECT id, "assetId", "sourceName", "sourceType"::text, classification::text, "piiIncluded", "retentionPolicy" FROM "DataSourceLink" ORDER BY "createdAt" DESC"#,
            )
            .fetch_all(&state.pool)
            .await?
        };

    let evals: Vec<(
        String,
        String,
        String,
        String,
        f64,
        f64,
        bool,
        DateTime<Utc>,
    )> = if is_owner {
        sqlx::query_as(
            r#"SELECT e.id, e."assetId", e."suiteName", e."evalType"::text, e."passRate", e.threshold, e.passed, e."evaluatedAt" FROM "EvalScorecard" e JOIN "AIAsset" a ON a.id = e."assetId" WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2)) ORDER BY e."evaluatedAt" DESC"#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"SELECT id, "assetId", "suiteName", "evalType"::text, "passRate", threshold, passed, "evaluatedAt" FROM "EvalScorecard" ORDER BY "evaluatedAt" DESC"#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let exceptions: Vec<(
        String,
        Option<String>,
        String,
        String,
        String,
        DateTime<Utc>,
        Option<String>,
    )> = if is_owner {
        sqlx::query_as(
                r#"SELECT ex.id, ex."assetId", ex.title, ex."businessUnit", ex.status::text, ex."expiresAt", ex."approvedBy" FROM "PolicyException" ex JOIN "AIAsset" a ON a.id = ex."assetId" WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2)) ORDER BY ex."expiresAt" ASC"#,
            )
            .bind(&session.id)
            .bind(&session.business_unit_id)
            .fetch_all(&state.pool)
            .await?
    } else {
        sqlx::query_as(
                r#"SELECT id, "assetId", title, "businessUnit", status::text, "expiresAt", "approvedBy" FROM "PolicyException" ORDER BY "expiresAt" ASC"#,
            )
            .fetch_all(&state.pool)
            .await?
    };

    let attestations: Vec<(String, String, String, String, String, String, bool, DateTime<Utc>)> = sqlx::query_as(
        r#"SELECT id, "policyName", "policyVersion", "businessUnit", "attestedByName", "attestedByEmail", "trainingCompleted", "attestedAt" FROM "PolicyAttestation" ORDER BY "attestedAt" DESC"#,
    )
    .fetch_all(&state.pool)
    .await?;

    let mcp_policies: Vec<(String, String, String, Vec<String>, String, bool, bool)> = if is_owner {
        sqlx::query_as(
            r#"SELECT m.id, m."assetId", m."serverName", m."allowedTools", m."riskTier"::text, m."requiresHitl", m."isApproved" FROM "McpServerPolicy" m JOIN "AIAsset" a ON a.id = m."assetId" WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2)) ORDER BY m."createdAt" DESC"#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"SELECT id, "assetId", "serverName", "allowedTools", "riskTier"::text, "requiresHitl", "isApproved" FROM "McpServerPolicy" ORDER BY "createdAt" DESC"#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    let a2a_links: Vec<(String, String, String, Vec<String>, i32, bool, bool)> = if is_owner {
        sqlx::query_as(
            r#"SELECT l.id, l."sourceAssetId", l."targetName", l."allowedSkills", l."maxHopDepth", l."allowPiiSharing", l."isApproved" FROM "A2aPeerLink" l JOIN "AIAsset" a ON a.id = l."sourceAssetId" WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2)) ORDER BY l."createdAt" DESC"#,
        )
        .bind(&session.id)
        .bind(&session.business_unit_id)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            r#"SELECT id, "sourceAssetId", "targetName", "allowedSkills", "maxHopDepth", "allowPiiSharing", "isApproved" FROM "A2aPeerLink" ORDER BY "createdAt" DESC"#,
        )
        .fetch_all(&state.pool)
        .await?
    };

    Ok(Json(json!({
        "bom": bom.into_iter().map(|r| json!({
            "id": r.0, "assetId": r.1, "componentType": r.2, "name": r.3, "version": r.4, "provider": r.5, "isApproved": r.6
        })).collect::<Vec<_>>(),
        "dataSources": data_sources.into_iter().map(|r| json!({
            "id": r.0, "assetId": r.1, "sourceName": r.2, "sourceType": r.3, "classification": r.4, "piiIncluded": r.5, "retentionPolicy": r.6
        })).collect::<Vec<_>>(),
        "evals": evals.into_iter().map(|r| json!({
            "id": r.0, "assetId": r.1, "suiteName": r.2, "evalType": r.3, "passRate": r.4, "threshold": r.5, "passed": r.6, "evaluatedAt": r.7
        })).collect::<Vec<_>>(),
        "exceptions": exceptions.into_iter().map(|r| json!({
            "id": r.0, "assetId": r.1, "title": r.2, "businessUnit": r.3, "status": r.4, "expiresAt": r.5, "approvedBy": r.6
        })).collect::<Vec<_>>(),
        "attestations": attestations.into_iter().map(|r| json!({
            "id": r.0, "policyName": r.1, "policyVersion": r.2, "businessUnit": r.3, "attestedByName": r.4, "attestedByEmail": r.5, "trainingCompleted": r.6, "attestedAt": r.7
        })).collect::<Vec<_>>(),
        "mcpPolicies": mcp_policies.into_iter().map(|r| json!({
            "id": r.0, "assetId": r.1, "serverName": r.2, "allowedTools": r.3, "riskTier": r.4, "requiresHitl": r.5, "isApproved": r.6
        })).collect::<Vec<_>>(),
        "a2aLinks": a2a_links.into_iter().map(|r| json!({
            "id": r.0, "sourceAssetId": r.1, "targetName": r.2, "allowedSkills": r.3, "maxHopDepth": r.4, "allowPiiSharing": r.5, "isApproved": r.6
        })).collect::<Vec<_>>(),
    }))
    .into_response())
}

pub async fn post_assurance(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<Value>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsWrite),
    )
    .await?;

    let is_approver = matches!(session.role, RoleCode::Admin | RoleCode::GovernanceOffice);
    let kind = body.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let id = uuid::Uuid::new_v4().to_string();
    let mut tx = state.pool.begin().await?;

    match kind {
        "BOM" => {
            let asset_id = body.get("assetId").and_then(|v| v.as_str()).unwrap_or("");
            let scope = load_asset_scope(&state.pool, asset_id).await?;
            ensure_asset_write(&session, &scope)?;
            let ct = body
                .get("componentType")
                .and_then(|v| v.as_str())
                .and_then(BomComponentType::from_str_opt)
                .unwrap_or(BomComponentType::Model);
            let name = body
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("Component");
            let approved = if is_approver {
                body.get("isApproved")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            } else {
                false
            };
            let (approved_by_id, approved_at): (Option<&str>, Option<DateTime<Utc>>) = if approved {
                (Some(session.id.as_str()), Some(Utc::now()))
            } else {
                (None, None)
            };
            sqlx::query(
                r#"INSERT INTO "AiBomComponent" (id, "assetId", "componentType", name, version, provider, "isApproved", "requestedById", "approvedById", "approvedAt", "createdAt", "updatedAt") VALUES ($1, $2, $3::"BomComponentType", $4, $5, $6, $7, $8, $9, $10, NOW(), NOW())"#,
            )
            .bind(&id)
            .bind(&scope.id)
            .bind(ct.as_str())
            .bind(name)
            .bind(body.get("version").and_then(|v| v.as_str()).unwrap_or("1.0"))
            .bind(body.get("provider").and_then(|v| v.as_str()))
            .bind(approved)
            .bind(&session.id)
            .bind(approved_by_id)
            .bind(approved_at)
            .execute(&mut *tx)
            .await?;
        }
        "DATA_SOURCE" => {
            let asset_id = body.get("assetId").and_then(|v| v.as_str()).unwrap_or("");
            let scope = load_asset_scope(&state.pool, asset_id).await?;
            ensure_asset_write(&session, &scope)?;
            let st = body
                .get("sourceType")
                .and_then(|v| v.as_str())
                .and_then(DataSourceType::from_str_opt)
                .unwrap_or(DataSourceType::VectorDb);
            let cl = body
                .get("classification")
                .and_then(|v| v.as_str())
                .and_then(DataSensitivity::from_str_opt)
                .unwrap_or(DataSensitivity::Internal);
            sqlx::query(
                r#"INSERT INTO "DataSourceLink" (id, "assetId", "sourceName", "sourceType", classification, "piiIncluded", "retentionPolicy", "createdAt", "updatedAt") VALUES ($1, $2, $3, $4::"DataSourceType", $5::"DataSensitivity", $6, $7, NOW(), NOW())"#,
            )
            .bind(&id)
            .bind(&scope.id)
            .bind(body.get("sourceName").and_then(|v| v.as_str()).unwrap_or("Data Source"))
            .bind(st.as_str())
            .bind(cl.as_str())
            .bind(body.get("piiIncluded").and_then(|v| v.as_bool()).unwrap_or(false))
            .bind(body.get("retentionPolicy").and_then(|v| v.as_str()))
            .execute(&mut *tx)
            .await?;
        }
        "EVAL" => {
            let asset_id = body.get("assetId").and_then(|v| v.as_str()).unwrap_or("");
            let scope = load_asset_scope(&state.pool, asset_id).await?;
            ensure_asset_write(&session, &scope)?;
            let et = body
                .get("evalType")
                .and_then(|v| v.as_str())
                .and_then(EvalType::from_str_opt)
                .unwrap_or(EvalType::RedTeam);
            let pass_rate = body.get("passRate").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let threshold = body
                .get("threshold")
                .and_then(|v| v.as_f64())
                .unwrap_or(85.0);
            sqlx::query(
                r#"INSERT INTO "EvalScorecard" (id, "assetId", "suiteName", "evalType", "passRate", threshold, passed, notes, "evaluatedAt", "createdAt") VALUES ($1, $2, $3, $4::"EvalType", $5, $6, $7, $8, NOW(), NOW())"#,
            )
            .bind(&id)
            .bind(&scope.id)
            .bind(body.get("suiteName").and_then(|v| v.as_str()).unwrap_or("Eval Suite"))
            .bind(et.as_str())
            .bind(pass_rate)
            .bind(threshold)
            .bind(pass_rate >= threshold)
            .bind(body.get("notes").and_then(|v| v.as_str()))
            .execute(&mut *tx)
            .await?;
        }
        "EXCEPTION" => {
            let opt_asset_id = body.get("assetId").and_then(|v| v.as_str());
            let resolved_asset_id = if let Some(aid) = opt_asset_id.filter(|s| !s.trim().is_empty())
            {
                let scope = load_asset_scope(&state.pool, aid).await?;
                ensure_asset_write(&session, &scope)?;
                Some(scope.id)
            } else if session.role == RoleCode::AssetOwner {
                return Err(AppError::Forbidden(
                    "Asset Owners may only create exceptions scoped to their own assets."
                        .to_string(),
                ));
            } else {
                None
            };
            let (status, approved_by, approved_by_id, approved_at): (
                &str,
                Option<&str>,
                Option<&str>,
                Option<DateTime<Utc>>,
            ) = if is_approver {
                (
                    "ACTIVE",
                    Some(session.id.as_str()),
                    Some(session.id.as_str()),
                    Some(Utc::now()),
                )
            } else {
                ("PENDING", None, None, None)
            };
            sqlx::query(
                r#"INSERT INTO "PolicyException" (id, "assetId", title, "businessUnit", justification, "compensatingControls", status, "expiresAt", "approvedBy", "requestedById", "approvedById", "approvedAt", "createdAt", "updatedAt") VALUES ($1, $2, $3, $4, $5, $6, $7::"ExceptionStatus", NOW() + INTERVAL '90 days', $8, $9, $10, $11, NOW(), NOW())"#,
            )
            .bind(&id)
            .bind(&resolved_asset_id)
            .bind(body.get("title").and_then(|v| v.as_str()).unwrap_or("Policy Exception"))
            .bind(body.get("businessUnit").and_then(|v| v.as_str()).unwrap_or("Enterprise"))
            .bind(body.get("justification").and_then(|v| v.as_str()).unwrap_or(""))
            .bind(body.get("compensatingControls").and_then(|v| v.as_str()).unwrap_or(""))
            .bind(status)
            .bind(approved_by)
            .bind(&session.id)
            .bind(approved_by_id)
            .bind(approved_at)
            .execute(&mut *tx)
            .await?;
        }
        "ATTESTATION" => {
            sqlx::query(
                r#"INSERT INTO "PolicyAttestation" (id, "policyName", "policyVersion", "businessUnit", "attestedByName", "attestedByEmail", "trainingCompleted", "attestedAt") VALUES ($1, $2, $3, $4, $5, $6, true, NOW())"#,
            )
            .bind(&id)
            .bind(body.get("policyName").and_then(|v| v.as_str()).unwrap_or("Acceptable AI Use Policy"))
            .bind(body.get("policyVersion").and_then(|v| v.as_str()).unwrap_or("2026.1"))
            .bind(body.get("businessUnit").and_then(|v| v.as_str()).unwrap_or("Enterprise"))
            .bind(&session.name)
            .bind(&session.email)
            .execute(&mut *tx)
            .await?;
        }
        "MCP" => {
            let asset_id = body.get("assetId").and_then(|v| v.as_str()).unwrap_or("");
            let scope = load_asset_scope(&state.pool, asset_id).await?;
            ensure_asset_write(&session, &scope)?;
            let tier = body
                .get("riskTier")
                .and_then(|v| v.as_str())
                .and_then(McpToolRiskTier::from_str_opt)
                .unwrap_or(McpToolRiskTier::ReadOnly);
            let tools: Vec<String> = body
                .get("allowedTools")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let approved = if is_approver {
                body.get("isApproved")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            } else {
                false
            };
            let (approved_by_id, approved_at): (Option<&str>, Option<DateTime<Utc>>) = if approved {
                (Some(session.id.as_str()), Some(Utc::now()))
            } else {
                (None, None)
            };
            sqlx::query(
                r#"INSERT INTO "McpServerPolicy" (id, "assetId", "serverName", "allowedTools", "riskTier", "requiresHitl", "isApproved", "requestedById", "approvedById", "approvedAt", "createdAt", "updatedAt") VALUES ($1, $2, $3, $4, $5::"McpToolRiskTier", $6, $7, $8, $9, $10, NOW(), NOW())"#,
            )
            .bind(&id)
            .bind(&scope.id)
            .bind(body.get("serverName").and_then(|v| v.as_str()).unwrap_or("mcp-server"))
            .bind(&tools)
            .bind(tier.as_str())
            .bind(body.get("requiresHitl").and_then(|v| v.as_bool()).unwrap_or(false))
            .bind(approved)
            .bind(&session.id)
            .bind(approved_by_id)
            .bind(approved_at)
            .execute(&mut *tx)
            .await?;
        }
        "A2A" => {
            let asset_id = body
                .get("sourceAssetId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let scope = load_asset_scope(&state.pool, asset_id).await?;
            ensure_asset_write(&session, &scope)?;
            let skills: Vec<String> = body
                .get("allowedSkills")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let approved = if is_approver {
                body.get("isApproved")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            } else {
                false
            };
            let (approved_by_id, approved_at): (Option<&str>, Option<DateTime<Utc>>) = if approved {
                (Some(session.id.as_str()), Some(Utc::now()))
            } else {
                (None, None)
            };
            sqlx::query(
                r#"INSERT INTO "A2aPeerLink" (id, "sourceAssetId", "targetName", "allowedSkills", "maxHopDepth", "allowPiiSharing", "isApproved", "requestedById", "approvedById", "approvedAt", "createdAt", "updatedAt") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW(), NOW())"#,
            )
            .bind(&id)
            .bind(&scope.id)
            .bind(body.get("targetName").and_then(|v| v.as_str()).unwrap_or("peer-agent"))
            .bind(&skills)
            .bind(body.get("maxHopDepth").and_then(|v| v.as_i64()).unwrap_or(2) as i32)
            .bind(body.get("allowPiiSharing").and_then(|v| v.as_bool()).unwrap_or(false))
            .bind(approved)
            .bind(&session.id)
            .bind(approved_by_id)
            .bind(approved_at)
            .execute(&mut *tx)
            .await?;
        }
        _ => return Err(AppError::BadRequest("Unknown assurance kind.".to_string())),
    }

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: format!("ASSURANCE_{kind}_CREATED"),
            entity_type: format!("ASSURANCE_{kind}"),
            entity_id: id.clone(),
            before_state: None,
            after_state: Some(json!({ "kind": kind })),
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(json!({ "ok": true, "id": id }))).into_response())
}

pub async fn patch_assurance(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<Value>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsWrite),
    )
    .await?;

    let is_approver = matches!(session.role, RoleCode::Admin | RoleCode::GovernanceOffice);
    let kind = body.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("");

    if kind == "EXCEPTION" {
        let mut tx = state.pool.begin().await?;
        let existing: Option<(Option<String>, String, Option<String>)> = sqlx::query_as(
            r#"SELECT "assetId", status::text, "requestedById" FROM "PolicyException" WHERE id = $1 FOR UPDATE"#,
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((opt_asset_id, prev_status, requested_by_id)) = existing else {
            return Err(AppError::NotFound(
                "Policy exception not found.".to_string(),
            ));
        };
        if let Some(ref asset_id) = opt_asset_id {
            let scope = load_asset_scope(&state.pool, asset_id).await?;
            ensure_asset_write(&session, &scope)?;
        } else if session.role == RoleCode::AssetOwner {
            return Err(AppError::Forbidden(
                "Insufficient permissions for portfolio-level exception.".to_string(),
            ));
        }

        let st = if action == "approve" {
            ExceptionStatus::Active
        } else {
            body.get("status")
                .and_then(|v| v.as_str())
                .and_then(ExceptionStatus::from_str_opt)
                .unwrap_or(ExceptionStatus::Revoked)
        };

        let self_approved = if st == ExceptionStatus::Active {
            if !is_approver {
                return Err(AppError::Forbidden(
                    "Only Admin or Governance Office may approve policy exceptions.".to_string(),
                ));
            }
            let sa = check_maker_checker(&mut tx, requested_by_id.as_deref(), &session.id).await?;
            sqlx::query(
                r#"UPDATE "PolicyException" SET status = 'ACTIVE'::"ExceptionStatus", "approvedBy" = $1, "approvedById" = $1, "approvedAt" = NOW(), "updatedAt" = NOW() WHERE id = $2"#,
            )
            .bind(&session.id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
            sa
        } else {
            sqlx::query(
                r#"UPDATE "PolicyException" SET status = $1::"ExceptionStatus", "updatedAt" = NOW() WHERE id = $2"#,
            )
            .bind(st.as_str())
            .bind(id)
            .execute(&mut *tx)
            .await?;
            false
        };

        append_audit_in_tx(
            &mut tx,
            AuditInput {
                actor_id: Some(session.id.clone()),
                actor_email: session.email.clone(),
                action: "ASSURANCE_EXCEPTION_UPDATED".to_string(),
                entity_type: "ASSURANCE_EXCEPTION".to_string(),
                entity_id: id.to_string(),
                before_state: Some(json!({ "status": prev_status })),
                after_state: Some(json!({ "status": st.as_str() })),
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
                    entity_type: "ASSURANCE_EXCEPTION".to_string(),
                    entity_id: id.to_string(),
                    before_state: None,
                    after_state: Some(json!({ "allowSelfApproval": true })),
                },
            )
            .await?;
        }
        tx.commit().await?;
    } else if matches!(kind, "BOM" | "MCP" | "A2A") && action == "approve" {
        if !is_approver {
            return Err(AppError::Forbidden(
                "Only Admin or Governance Office may approve assurance records.".to_string(),
            ));
        }
        let (table, asset_col) = match kind {
            "BOM" => ("AiBomComponent", "assetId"),
            "MCP" => ("McpServerPolicy", "assetId"),
            _ => ("A2aPeerLink", "sourceAssetId"),
        };
        let mut tx = state.pool.begin().await?;
        let select_sql = format!(
            r#"SELECT "{asset_col}", "isApproved", "requestedById" FROM "{table}" WHERE id = $1 FOR UPDATE"#
        );
        let existing: Option<(String, bool, Option<String>)> = sqlx::query_as(&select_sql)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some((asset_id, prev_approved, requested_by_id)) = existing else {
            return Err(AppError::NotFound(
                "Assurance record not found.".to_string(),
            ));
        };
        let scope = load_asset_scope(&state.pool, &asset_id).await?;
        ensure_asset_write(&session, &scope)?;
        let self_approved =
            check_maker_checker(&mut tx, requested_by_id.as_deref(), &session.id).await?;
        let update_sql = format!(
            r#"UPDATE "{table}" SET "isApproved" = true, "approvedById" = $1, "approvedAt" = NOW(), "updatedAt" = NOW() WHERE id = $2"#
        );
        sqlx::query(&update_sql)
            .bind(&session.id)
            .bind(id)
            .execute(&mut *tx)
            .await?;

        append_audit_in_tx(
            &mut tx,
            AuditInput {
                actor_id: Some(session.id.clone()),
                actor_email: session.email.clone(),
                action: format!("ASSURANCE_{kind}_APPROVED"),
                entity_type: format!("ASSURANCE_{kind}"),
                entity_id: id.to_string(),
                before_state: Some(json!({ "isApproved": prev_approved })),
                after_state: Some(json!({ "isApproved": true })),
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
                    entity_type: format!("ASSURANCE_{kind}"),
                    entity_id: id.to_string(),
                    before_state: None,
                    after_state: Some(json!({ "allowSelfApproval": true })),
                },
            )
            .await?;
        }
        tx.commit().await?;
    } else {
        return Err(AppError::BadRequest(
            "Unsupported assurance update action.".to_string(),
        ));
    }

    Ok(Json(json!({ "ok": true })).into_response())
}

#[derive(Deserialize)]
pub struct DeleteAssuranceQuery {
    pub kind: String,
    pub id: String,
}

pub async fn delete_assurance(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<DeleteAssuranceQuery>,
) -> AppResult<Response> {
    let token = crate::auth::session::extract_session_token(&jar);
    let session = require_api_session(
        &state.pool,
        &state.config,
        token,
        Some(Permission::AssetsWrite),
    )
    .await?;

    let (table, asset_col) = match q.kind.as_str() {
        "BOM" => (Some("AiBomComponent"), "assetId"),
        "DATA_SOURCE" => (Some("DataSourceLink"), "assetId"),
        "EVAL" => (Some("EvalScorecard"), "assetId"),
        "EXCEPTION" => (Some("PolicyException"), "assetId"),
        "MCP" => (Some("McpServerPolicy"), "assetId"),
        "A2A" => (Some("A2aPeerLink"), "sourceAssetId"),
        _ => (None, ""),
    };
    let Some(tbl) = table else {
        return Err(AppError::BadRequest("Invalid assurance kind.".to_string()));
    };

    let mut tx = state.pool.begin().await?;
    let select_sql = format!(r#"SELECT "{asset_col}" FROM "{tbl}" WHERE id = $1 FOR UPDATE"#);
    let existing: Option<(Option<String>,)> = sqlx::query_as(&select_sql)
        .bind(&q.id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some((opt_asset_id,)) = existing else {
        return Err(AppError::NotFound(
            "Assurance record not found.".to_string(),
        ));
    };
    if let Some(ref asset_id) = opt_asset_id {
        let scope = load_asset_scope(&state.pool, asset_id).await?;
        ensure_asset_write(&session, &scope)?;
    } else if session.role == RoleCode::AssetOwner {
        return Err(AppError::Forbidden(
            "Insufficient permissions for portfolio-level assurance record.".to_string(),
        ));
    }

    let sql = format!(r#"DELETE FROM "{tbl}" WHERE id = $1"#);
    sqlx::query(&sql).bind(&q.id).execute(&mut *tx).await?;

    append_audit_in_tx(
        &mut tx,
        AuditInput {
            actor_id: Some(session.id),
            actor_email: session.email,
            action: format!("ASSURANCE_{}_DELETED", q.kind),
            entity_type: format!("ASSURANCE_{}", q.kind),
            entity_id: q.id,
            before_state: Some(json!({ "kind": q.kind, "assetId": opt_asset_id })),
            after_state: None,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({ "ok": true })).into_response())
}
