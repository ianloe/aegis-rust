use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;

use crate::{
    auth::{password::hash_password, password_policy::validate_new_password},
    config::AppConfig,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FrameCriterionSeed {
    dimension: String,
    code: String,
    title: String,
    description: String,
    sort_order: i32,
    is_placeholder: bool,
    rubric_json: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AaefProfileSeed {
    code: String,
    name: String,
    description: String,
    governance_consequence: String,
    required_action: String,
    sort_order: i32,
    is_placeholder: bool,
    rule_config_json: Value,
}

#[derive(Deserialize)]
struct FrameworkReqSeed {
    code: String,
    title: String,
    description: String,
}

#[derive(Deserialize)]
struct FrameworkSeed {
    code: String,
    name: String,
    version: String,
    description: String,
    requirements: Vec<FrameworkReqSeed>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GovConfigSeedItem {
    key: String,
    description: String,
    value_json: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ValueModelSeedItem {
    code: String,
    name: String,
    description: String,
    is_placeholder: bool,
    is_active: bool,
    config_json: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GovConfigFile {
    configs: Vec<GovConfigSeedItem>,
    value_models: Vec<ValueModelSeedItem>,
}

pub async fn seed_reference_config(pool: &PgPool, cfg: &AppConfig) -> anyhow::Result<()> {
    let roles = [
        (
            "ADMIN",
            "Administrator",
            "System configuration, rubrics, profile rules, and user management.",
        ),
        (
            "GOVERNANCE_OFFICE",
            "AI Governance Office",
            "Full governance oversight, approvals, sign-offs, and crosswalk management.",
        ),
        (
            "ASSET_OWNER",
            "Asset Owner",
            "Manage assigned AI assets, authority proposals, costs, benefits, and actions.",
        ),
        (
            "ASSESSOR",
            "Assessor",
            "Conduct FRAME assessments, AAEF agent appraisals, and control effectiveness tests.",
        ),
        (
            "EXECUTIVE",
            "Executive",
            "Read-only access to portfolio dashboards, registers, and board packs.",
        ),
        (
            "AUDITOR",
            "Auditor",
            "Read-only access across all governance records plus full immutable audit log.",
        ),
    ];

    for (code, name, desc) in roles {
        sqlx::query(
            r#"
            INSERT INTO "Role" (id, code, name, description)
            VALUES ($1, $2::"RoleCode", $3, $4)
            ON CONFLICT (code) DO NOTHING
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(code)
        .bind(name)
        .bind(desc)
        .execute(pool)
        .await?;
    }

    // Seed FRAME criteria
    if let Ok(raw) = std::fs::read_to_string("seed-data/frame-criteria.json") {
        let criteria: Vec<FrameCriterionSeed> = serde_json::from_str(&raw)?;
        for c in criteria {
            sqlx::query(
                r#"
                INSERT INTO "FrameCriterion"
                  (id, dimension, code, title, description, "rubricJson", "isPlaceholder", "isActive", "sortOrder")
                VALUES ($1, $2::"FrameDimension", $3, $4, $5, $6, $7, true, $8)
                ON CONFLICT (code) DO NOTHING
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&c.dimension)
            .bind(&c.code)
            .bind(&c.title)
            .bind(&c.description)
            .bind(&c.rubric_json)
            .bind(c.is_placeholder)
            .bind(c.sort_order)
            .execute(pool)
            .await?;
        }
    }

    // Seed AAEF profiles
    if let Ok(raw) = std::fs::read_to_string("seed-data/aaef-profiles.json") {
        let profiles: Vec<AaefProfileSeed> = serde_json::from_str(&raw)?;
        for p in profiles {
            sqlx::query(
                r#"
                INSERT INTO "PerformanceProfile"
                  (id, code, name, description, "governanceConsequence", "requiredAction", "ruleConfigJson", "isPlaceholder", "sortOrder")
                VALUES ($1, $2::"ProfileCode", $3, $4, $5, $6, $7, $8, $9)
                ON CONFLICT (code) DO NOTHING
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&p.code)
            .bind(&p.name)
            .bind(&p.description)
            .bind(&p.governance_consequence)
            .bind(&p.required_action)
            .bind(&p.rule_config_json)
            .bind(p.is_placeholder)
            .bind(p.sort_order)
            .execute(pool)
            .await?;
        }
    }

    // Seed frameworks and requirements
    if let Ok(raw) = std::fs::read_to_string("seed-data/frameworks.json") {
        let frameworks: Vec<FrameworkSeed> = serde_json::from_str(&raw)?;
        for fw in frameworks {
            let fw_id = uuid::Uuid::new_v4().to_string();
            sqlx::query(
                r#"
                INSERT INTO "Framework" (id, code, name, version, description, "isActive")
                VALUES ($1, $2, $3, $4, $5, true)
                ON CONFLICT (code) DO NOTHING
                "#,
            )
            .bind(&fw_id)
            .bind(&fw.code)
            .bind(&fw.name)
            .bind(&fw.version)
            .bind(&fw.description)
            .execute(pool)
            .await?;

            let actual_fw_id: (String,) =
                sqlx::query_as(r#"SELECT id FROM "Framework" WHERE code = $1"#)
                    .bind(&fw.code)
                    .fetch_one(pool)
                    .await?;

            for req in fw.requirements {
                sqlx::query(
                    r#"
                    INSERT INTO "FrameworkRequirement" (id, "frameworkId", code, title, description)
                    VALUES ($1, $2, $3, $4, $5)
                    ON CONFLICT ("frameworkId", code) DO NOTHING
                    "#,
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(&actual_fw_id.0)
                .bind(&req.code)
                .bind(&req.title)
                .bind(&req.description)
                .execute(pool)
                .await?;
            }
        }
    }

    // Seed governance config and value models
    if let Ok(raw) = std::fs::read_to_string("seed-data/governance-config.json") {
        let gov_data: GovConfigFile = serde_json::from_str(&raw)?;
        for item in gov_data.configs {
            sqlx::query(
                r#"
                INSERT INTO "GovernanceConfig" (id, key, "valueJson", description, "updatedAt")
                VALUES ($1, $2, $3, $4, NOW())
                ON CONFLICT (key) DO NOTHING
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&item.key)
            .bind(&item.value_json)
            .bind(&item.description)
            .execute(pool)
            .await?;
        }
        sqlx::query(
            r#"
            INSERT INTO "GovernanceConfig" (id, key, "valueJson", description, "updatedAt")
            VALUES ($1, 'allowSelfApproval', 'false'::jsonb, 'Allow approver to equal requester (maker-checker override)', NOW())
            ON CONFLICT (key) DO NOTHING
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .execute(pool)
        .await?;
        for vm in gov_data.value_models {
            sqlx::query(
                r#"
                INSERT INTO "ValueModel" (id, code, name, description, "isPlaceholder", "isActive", "configJson")
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                ON CONFLICT (code) DO NOTHING
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&vm.code)
            .bind(&vm.name)
            .bind(&vm.description)
            .bind(vm.is_placeholder)
            .bind(vm.is_active)
            .bind(&vm.config_json)
            .execute(pool)
            .await?;
        }
    }

    // Default organisation
    let existing_org: Option<(String,)> =
        sqlx::query_as(r#"SELECT id FROM "Organisation" LIMIT 1"#)
            .fetch_optional(pool)
            .await?;
    let org_id = if let Some((id,)) = existing_org {
        id
    } else {
        let id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            r#"
            INSERT INTO "Organisation" (id, name, "defaultCurrency", "createdAt", "updatedAt")
            VALUES ($1, 'Meridian Enterprise Group', 'SGD', NOW(), NOW())
            "#,
        )
        .bind(&id)
        .execute(pool)
        .await?;
        id
    };

    // Default business unit if none exists
    let bu_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "BusinessUnit""#)
        .fetch_one(pool)
        .await?;
    if bu_count.0 == 0 {
        sqlx::query(
            r#"
            INSERT INTO "BusinessUnit" (id, "organisationId", code, name, country, "headName", "createdAt", "updatedAt")
            VALUES
              ($1, $2, 'SG-CORP', 'Singapore Corporate & Operations', 'Singapore', 'Alex Tan', NOW(), NOW()),
              ($3, $2, 'MY-DIG', 'Malaysia Digital Banking', 'Malaysia', 'Priya Nair', NOW(), NOW()),
              ($4, $2, 'SG-RISK', 'Enterprise Risk & Compliance', 'Singapore', 'Marcus Lim', NOW(), NOW())
            ON CONFLICT (code) DO NOTHING
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&org_id)
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(uuid::Uuid::new_v4().to_string())
        .execute(pool)
        .await?;
    }

    // Initial admin user
    if let Some(ref admin_pw) = cfg.initial_admin_password {
        validate_new_password(admin_pw, &cfg.initial_admin_email)
            .map_err(|e| anyhow::anyhow!("INITIAL_ADMIN_PASSWORD fails password policy: {e}"))?;
        let exists: Option<(String,)> = sqlx::query_as(r#"SELECT id FROM "User" WHERE email = $1"#)
            .bind(&cfg.initial_admin_email)
            .fetch_optional(pool)
            .await?;
        if exists.is_none() {
            let role_id: (String,) =
                sqlx::query_as(r#"SELECT id FROM "Role" WHERE code::text = 'ADMIN'"#)
                    .fetch_one(pool)
                    .await?;
            sqlx::query(
                r#"
                INSERT INTO "User" (id, email, name, "passwordHash", "roleId", "isActive", "sessionVersion", "mustChangePassword", "createdAt", "updatedAt")
                VALUES ($1, $2, 'System Administrator', $3, $4, true, 1, true, NOW(), NOW())
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&cfg.initial_admin_email)
            .bind(hash_password(admin_pw))
            .bind(&role_id.0)
            .execute(pool)
            .await?;
            tracing::info!(email = %cfg.initial_admin_email, "Created initial admin user");
        }
    }

    // Default alert rules
    let alert_rules = [
        (
            "AAEF_PROFILE_DOWNGRADE",
            "AAEF Profile Downgrade",
            "Trigger when an AI agent is assigned Restricted or Under Review, or logs a boundary breach.",
        ),
        (
            "RISK_APPETITE_BREACH",
            "Risk Appetite Breach",
            "Trigger when a residual risk score exceeds the configured Risk Appetite threshold.",
        ),
        (
            "APPRAISAL_OVERDUE",
            "Overdue AAEF Appraisal",
            "Trigger when a scheduled 30-day, 90-day, or periodic agent appraisal is overdue.",
        ),
        (
            "STAGE_GATE_PENDING",
            "Stage-Gate Approval Requested",
            "Trigger when an Asset Owner requests promotion to Pilot, Production, or Autonomous.",
        ),
        (
            "ACTION_OVERDUE",
            "Overdue Governance Action",
            "Trigger when a remediation action passes its due date without closure.",
        ),
        (
            "SHADOW_AI_DETECTED",
            "Shadow AI Detected (SASE / DNS / IdP)",
            "Triggers when network or identity telemetry detects unregistered AI service usage.",
        ),
    ];
    for (ev, label, desc) in alert_rules {
        sqlx::query(
            r#"
            INSERT INTO "AlertRule" (id, "eventType", label, description, "isEnabled", channel, "updatedAt")
            VALUES ($1, $2, $3, $4, true, 'IN_APP', NOW())
            ON CONFLICT ("eventType") DO NOTHING
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(ev)
        .bind(label)
        .bind(desc)
        .execute(pool)
        .await?;
    }

    Ok(())
}
