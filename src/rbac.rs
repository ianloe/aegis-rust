use sqlx::PgPool;

use crate::{
    auth::session::SessionUser,
    error::{AppError, AppResult},
    models::RoleCode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    AssetsRead,
    AssetsWrite,
    FrameAssess,
    AuthorityWrite,
    AaefAppraise,
    AaefSignoff,
    RisksWrite,
    ControlsTest,
    IncidentsWrite,
    RoiWrite,
    ActionsWrite,
    EvidenceWrite,
    ShadowAiTriage,
    AdminConfig,
    AuditRead,
}

pub fn has_permission(role: RoleCode, permission: Permission) -> bool {
    match role {
        RoleCode::Admin => true,
        RoleCode::GovernanceOffice => !matches!(permission, Permission::AdminConfig),
        RoleCode::AssetOwner => matches!(
            permission,
            Permission::AssetsRead
                | Permission::AssetsWrite
                | Permission::AuthorityWrite
                | Permission::RisksWrite
                | Permission::IncidentsWrite
                | Permission::RoiWrite
                | Permission::ActionsWrite
                | Permission::EvidenceWrite
        ),
        RoleCode::Assessor => matches!(
            permission,
            Permission::AssetsRead
                | Permission::FrameAssess
                | Permission::AaefAppraise
                | Permission::ControlsTest
                | Permission::IncidentsWrite
                | Permission::ActionsWrite
                | Permission::EvidenceWrite
        ),
        RoleCode::Executive => matches!(permission, Permission::AssetsRead),
        RoleCode::Auditor => matches!(permission, Permission::AssetsRead | Permission::AuditRead),
    }
}

pub fn can_write(role: RoleCode) -> bool {
    !matches!(role, RoleCode::Executive | RoleCode::Auditor)
}

pub fn can_access_asset_for_write(
    user_id: &str,
    user_role: RoleCode,
    user_bu_id: Option<&str>,
    asset_owner_id: Option<&str>,
    asset_overseer_id: Option<&str>,
    asset_bu_id: &str,
) -> bool {
    if matches!(user_role, RoleCode::Admin | RoleCode::GovernanceOffice) {
        return true;
    }
    if user_role == RoleCode::AssetOwner {
        return asset_owner_id == Some(user_id)
            || asset_overseer_id == Some(user_id)
            || user_bu_id.map(|bu| bu == asset_bu_id).unwrap_or(false);
    }
    false
}

pub fn can_access_asset_for_read(
    user_id: &str,
    user_role: RoleCode,
    user_bu_id: Option<&str>,
    asset_owner_id: Option<&str>,
    asset_overseer_id: Option<&str>,
    asset_bu_id: &str,
) -> bool {
    if user_role != RoleCode::AssetOwner {
        return true;
    }
    asset_owner_id == Some(user_id)
        || asset_overseer_id == Some(user_id)
        || user_bu_id.map(|bu| bu == asset_bu_id).unwrap_or(false)
}

#[derive(Debug, Clone)]
pub struct AssetScope {
    pub id: String,
    pub asset_code: String,
    pub owner_id: Option<String>,
    pub overseer_id: Option<String>,
    pub business_unit_id: String,
    pub runtime_gate_status: String,
}

pub async fn load_asset_scope(pool: &PgPool, asset_id_or_code: &str) -> AppResult<AssetScope> {
    let row: Option<(
        String,
        String,
        Option<String>,
        Option<String>,
        String,
        String,
    )> = sqlx::query_as(
        r#"
        SELECT id, "assetCode", "ownerId", "overseerId", "businessUnitId", "runtimeGateStatus"::text
        FROM "AIAsset"
        WHERE id = $1 OR "assetCode" = $1
        "#,
    )
    .bind(asset_id_or_code)
    .fetch_optional(pool)
    .await?;

    let Some((id, asset_code, owner_id, overseer_id, business_unit_id, runtime_gate_status)) = row
    else {
        return Err(AppError::NotFound("AI asset not found.".to_string()));
    };

    Ok(AssetScope {
        id,
        asset_code,
        owner_id,
        overseer_id,
        business_unit_id,
        runtime_gate_status,
    })
}

/// Returns 404 (not 403) when the caller cannot read the asset, so existence is not leaked.
pub fn ensure_asset_read(session: &SessionUser, scope: &AssetScope) -> AppResult<()> {
    if can_access_asset_for_read(
        &session.id,
        session.role,
        session.business_unit_id.as_deref(),
        scope.owner_id.as_deref(),
        scope.overseer_id.as_deref(),
        &scope.business_unit_id,
    ) {
        Ok(())
    } else {
        Err(AppError::NotFound("AI asset not found.".to_string()))
    }
}

pub fn ensure_asset_write(session: &SessionUser, scope: &AssetScope) -> AppResult<()> {
    if can_access_asset_for_write(
        &session.id,
        session.role,
        session.business_unit_id.as_deref(),
        scope.owner_id.as_deref(),
        scope.overseer_id.as_deref(),
        &scope.business_unit_id,
    ) {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "Insufficient permissions for this asset.".to_string(),
        ))
    }
}

/// Validates an evidence target `(entity_type, entity_id)` against a fixed allowlist of
/// entity types, verifies that the target record exists, and returns its parent `assetId`
/// (if asset-scoped).
pub async fn resolve_evidence_asset_id(
    pool: &PgPool,
    entity_type: &str,
    entity_id: &str,
) -> AppResult<Option<String>> {
    let normalized = entity_type.trim().to_uppercase();
    match normalized.as_str() {
        "AI_ASSET" => {
            let scope = load_asset_scope(pool, entity_id).await?;
            Ok(Some(scope.id))
        }
        "RISK" => {
            let row: Option<(String,)> =
                sqlx::query_as(r#"SELECT "assetId" FROM "Risk" WHERE id = $1"#)
                    .bind(entity_id)
                    .fetch_optional(pool)
                    .await?;
            let (aid,) =
                row.ok_or_else(|| AppError::BadRequest("Target risk not found.".to_string()))?;
            Ok(Some(aid))
        }
        "INCIDENT" => {
            let row: Option<(String,)> =
                sqlx::query_as(r#"SELECT "assetId" FROM "Incident" WHERE id = $1"#)
                    .bind(entity_id)
                    .fetch_optional(pool)
                    .await?;
            let (aid,) =
                row.ok_or_else(|| AppError::BadRequest("Target incident not found.".to_string()))?;
            Ok(Some(aid))
        }
        "AAEF_APPRAISAL" => {
            let row: Option<(String,)> =
                sqlx::query_as(r#"SELECT "assetId" FROM "AaefAppraisal" WHERE id = $1"#)
                    .bind(entity_id)
                    .fetch_optional(pool)
                    .await?;
            let (aid,) =
                row.ok_or_else(|| AppError::BadRequest("Target appraisal not found.".to_string()))?;
            Ok(Some(aid))
        }
        "FRAME_ASSESSMENT" => {
            let row: Option<(String,)> =
                sqlx::query_as(r#"SELECT "assetId" FROM "FrameAssessment" WHERE id = $1"#)
                    .bind(entity_id)
                    .fetch_optional(pool)
                    .await?;
            let (aid,) = row.ok_or_else(|| {
                AppError::BadRequest("Target FRAME assessment not found.".to_string())
            })?;
            Ok(Some(aid))
        }
        "BOUNDARY_BREACH" => {
            let row: Option<(String,)> =
                sqlx::query_as(r#"SELECT "assetId" FROM "BoundaryBreach" WHERE id = $1"#)
                    .bind(entity_id)
                    .fetch_optional(pool)
                    .await?;
            let (aid,) = row.ok_or_else(|| {
                AppError::BadRequest("Target boundary breach not found.".to_string())
            })?;
            Ok(Some(aid))
        }
        "STAGE_GATE" => {
            let row: Option<(String,)> =
                sqlx::query_as(r#"SELECT "assetId" FROM "StageGateRequest" WHERE id = $1"#)
                    .bind(entity_id)
                    .fetch_optional(pool)
                    .await?;
            let (aid,) = row.ok_or_else(|| {
                AppError::BadRequest("Target stage-gate request not found.".to_string())
            })?;
            Ok(Some(aid))
        }
        "VENDOR_ASSESSMENT" => {
            let row: Option<(String,)> =
                sqlx::query_as(r#"SELECT "assetId" FROM "VendorAssessment" WHERE id = $1"#)
                    .bind(entity_id)
                    .fetch_optional(pool)
                    .await?;
            let (aid,) = row.ok_or_else(|| {
                AppError::BadRequest("Target vendor assessment not found.".to_string())
            })?;
            Ok(Some(aid))
        }
        "CONTROL" => {
            let row: Option<(String,)> =
                sqlx::query_as(r#"SELECT id FROM "Control" WHERE id = $1"#)
                    .bind(entity_id)
                    .fetch_optional(pool)
                    .await?;
            row.ok_or_else(|| AppError::BadRequest("Target control not found.".to_string()))?;
            Ok(None)
        }
        _ => Err(AppError::BadRequest(
            "Invalid entityType for evidence.".to_string(),
        )),
    }
}

/// Enforce maker-checker separation on approvals. Returns `Ok(true)` if the actor
/// equals the requester and `GovernanceConfig.allowSelfApproval` is enabled (caller
/// must audit `SELF_APPROVED`), `Ok(false)` if they differ, or `409 Conflict` if
/// self-approval is disallowed.
pub async fn check_maker_checker(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    requester_id: Option<&str>,
    actor_id: &str,
) -> AppResult<bool> {
    if requester_id != Some(actor_id) {
        return Ok(false);
    }

    let cfg_row: Option<(serde_json::Value,)> = sqlx::query_as(
        r#"SELECT "valueJson" FROM "GovernanceConfig" WHERE key = 'allowSelfApproval'"#,
    )
    .fetch_optional(&mut **tx)
    .await?;

    let allowed = cfg_row
        .and_then(|(v,)| {
            v.as_bool()
                .or_else(|| v.get("enabled").and_then(|b| b.as_bool()))
        })
        .unwrap_or(false);

    if !allowed {
        return Err(AppError::Conflict(
            "Approver must be different from the requester.".to_string(),
        ));
    }

    Ok(true)
}
