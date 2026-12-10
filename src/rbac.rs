use crate::models::RoleCode;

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
