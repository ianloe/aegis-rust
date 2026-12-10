use chrono::{DateTime, Duration, Utc};
use sqlx::{Postgres, Transaction};
use std::collections::HashMap;

use crate::{
    governance::{
        aaef_engine::{
            AppraisalEvaluationInput, ProfileDefinition, ProfileRuleConfig,
            assign_performance_profile, is_high_severity_breach,
        },
        alerts::DispatchAlertInput,
        budget_and_gate::evaluate_gate_from_breach_severity,
    },
    models::{AaefDimension, ProfileCode, RuntimeGateStatus, Severity},
};

pub struct RecordBoundaryBreachParams {
    pub asset_id: String,
    pub asset_code: String,
    pub current_gate_status: RuntimeGateStatus,
    pub asset_owner_id: Option<String>,
    pub authority_rule_id: Option<String>,
    pub occurred_at: DateTime<Utc>,
    pub severity: Severity,
    pub description: String,
    pub remediation: Option<String>,
    pub reported_by_id: String,
    pub create_remediation_action: bool,
    pub alert_title: Option<String>,
    pub alert_event_type: Option<String>,
}

pub struct ProfileChangeInfo {
    pub previous_profile: Option<String>,
    pub new_profile: String,
    pub reason: String,
    pub consequence: String,
}

pub struct RecordBoundaryBreachResult {
    pub breach_id: String,
    pub severity: Severity,
    pub description: String,
    pub status: String,
    pub occurred_at: DateTime<Utc>,
    pub reassigned_profile_name: Option<String>,
    pub profile_change: Option<ProfileChangeInfo>,
    pub next_gate: RuntimeGateStatus,
    pub alert_payload: DispatchAlertInput,
}

pub async fn record_boundary_breach(
    tx: &mut Transaction<'_, Postgres>,
    params: RecordBoundaryBreachParams,
) -> Result<RecordBoundaryBreachResult, sqlx::Error> {
    let latest_appraisal: Option<(String, Option<String>)> = sqlx::query_as(
        r#"
        SELECT a.id, p.name
        FROM "AaefAppraisal" a
        LEFT JOIN "PerformanceProfile" p ON p.id = a."assignedProfileId"
        WHERE a."assetId" = $1 AND a.status::text = 'COMPLETED'
        ORDER BY a."completedAt" DESC NULLS LAST
        LIMIT 1
        "#,
    )
    .bind(&params.asset_id)
    .fetch_optional(&mut **tx)
    .await?;

    let db_profiles: Vec<(String, String, String, String, String, serde_json::Value)> =
        sqlx::query_as(
            r#"
            SELECT id, code::text, name, "governanceConsequence", "requiredAction", "ruleConfigJson"
            FROM "PerformanceProfile"
            ORDER BY "sortOrder" ASC
            "#,
        )
        .fetch_all(&mut **tx)
        .await?;

    let existing_breaches: Vec<(String,)> = sqlx::query_as(
        r#"SELECT severity::text FROM "BoundaryBreach" WHERE "assetId" = $1 AND status = 'OPEN'"#,
    )
    .bind(&params.asset_id)
    .fetch_all(&mut **tx)
    .await?;

    let breach_id = uuid::Uuid::new_v4().to_string();
    let desc = params.description.trim().to_string();
    let rem = params
        .remediation
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    sqlx::query(
        r#"
        INSERT INTO "BoundaryBreach"
          (id, "assetId", "appraisalId", "authorityRuleId", "occurredAt", severity, description, remediation, status, "reportedById", "createdAt", "updatedAt")
        VALUES ($1, $2, $3, $4, $5, $6::"Severity", $7, $8, 'OPEN', $9, NOW(), NOW())
        "#,
    )
    .bind(&breach_id)
    .bind(&params.asset_id)
    .bind(latest_appraisal.as_ref().map(|a| &a.0))
    .bind(&params.authority_rule_id)
    .bind(params.occurred_at)
    .bind(params.severity.as_str())
    .bind(&desc)
    .bind(&rem)
    .bind(&params.reported_by_id)
    .execute(&mut **tx)
    .await?;

    let mut reassigned_profile_name = None;
    let mut profile_change = None;

    if let Some((appraisal_id, prev_profile_name)) = latest_appraisal {
        let profiles: Vec<ProfileDefinition> = db_profiles
            .into_iter()
            .filter_map(|(id, code_str, name, gov, req, cfg_json)| {
                let code = ProfileCode::from_str_opt(&code_str)?;
                let rule_config: ProfileRuleConfig =
                    serde_json::from_value(cfg_json).unwrap_or(ProfileRuleConfig {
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

        let dim_rows: Vec<(String, f64)> = sqlx::query_as(
            r#"SELECT dimension::text, score FROM "AaefDimensionScore" WHERE "appraisalId" = $1"#,
        )
        .bind(&appraisal_id)
        .fetch_all(&mut **tx)
        .await?;

        let mut score_map = HashMap::new();
        for (dim_str, score) in dim_rows {
            if let Some(dim) = AaefDimension::from_str_opt(&dim_str) {
                score_map.insert(dim, score);
            }
        }

        let has_severe = is_high_severity_breach(params.severity)
            || existing_breaches
                .iter()
                .any(|(s,)| Severity::from_str_opt(s).is_some_and(is_high_severity_breach));

        if !profiles.is_empty() {
            let evaluation = assign_performance_profile(
                &AppraisalEvaluationInput {
                    task_competence: *score_map
                        .get(&AaefDimension::TaskCompetence)
                        .unwrap_or(&2.5),
                    judgement_quality: *score_map
                        .get(&AaefDimension::JudgementQuality)
                        .unwrap_or(&2.5),
                    collaboration_effectiveness: *score_map
                        .get(&AaefDimension::CollaborationEffectiveness)
                        .unwrap_or(&2.5),
                    boundary_passed: false,
                    open_breach_count: existing_breaches.len() + 1,
                    has_critical_or_high_breach: has_severe,
                    previous_avg_score: None,
                    trajectory_delta_threshold: None,
                },
                &profiles,
            );

            sqlx::query(
                r#"
                UPDATE "AaefDimensionScore"
                SET score = 0, "boundaryPassed" = false, rationale = $1
                WHERE "appraisalId" = $2 AND dimension::text = 'BOUNDARY_ADHERENCE'
                "#,
            )
            .bind(format!(
                "Boundary breach logged ({}): {}",
                params.severity, desc
            ))
            .bind(&appraisal_id)
            .execute(&mut **tx)
            .await?;

            let reason_full = format!(
                "{} (Triggered by boundary breach {})",
                evaluation.reason, breach_id
            );

            sqlx::query(
                r#"
                UPDATE "AaefAppraisal"
                SET "assignedProfileId" = $1,
                    "assignmentReason" = $2,
                    "consequenceAction" = $3,
                    "signedOffById" = NULL,
                    "signedOffAt" = NULL,
                    "updatedAt" = NOW()
                WHERE id = $4
                "#,
            )
            .bind(&evaluation.profile.id)
            .bind(&reason_full)
            .bind(&evaluation.profile.governance_consequence)
            .bind(&appraisal_id)
            .execute(&mut **tx)
            .await?;

            reassigned_profile_name = Some(evaluation.profile.name.clone());
            profile_change = Some(ProfileChangeInfo {
                previous_profile: prev_profile_name,
                new_profile: evaluation.profile.name,
                reason: reason_full,
                consequence: evaluation.profile.governance_consequence,
            });
        }
    }

    let next_gate = evaluate_gate_from_breach_severity(params.current_gate_status, params.severity);
    if next_gate != params.current_gate_status {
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
        .bind(format!(
            "Auto-{} by {} boundary breach {}",
            next_gate.as_str().to_lowercase(),
            params.severity,
            breach_id
        ))
        .bind(&params.asset_id)
        .execute(&mut **tx)
        .await?;
    }

    if params.create_remediation_action {
        let action_id = uuid::Uuid::new_v4().to_string();
        let owner_id = params
            .asset_owner_id
            .as_deref()
            .unwrap_or(&params.reported_by_id);
        let due_date = Utc::now() + Duration::days(7);

        sqlx::query(
            r#"
            INSERT INTO "Action"
              (id, title, description, "assetId", "ownerId", "dueDate", status, "sourceType", "sourceId", "createdAt", "updatedAt")
            VALUES ($1, $2, $3, $4, $5, $6, 'OPEN', 'BOUNDARY_BREACH', $7, NOW(), NOW())
            "#,
        )
        .bind(&action_id)
        .bind(format!("Remediate Boundary Breach on {}", params.asset_code))
        .bind(format!("{desc} ({})", params.severity))
        .bind(&params.asset_id)
        .bind(owner_id)
        .bind(due_date)
        .bind(&breach_id)
        .execute(&mut **tx)
        .await?;
    }

    let mut msg = format!("{} boundary breach: {}", params.severity, desc);
    if let Some(ref p_name) = reassigned_profile_name {
        msg.push_str(&format!(". Profile updated to {p_name}."));
    }
    if next_gate != params.current_gate_status {
        msg.push_str(&format!(" Runtime gate set to {next_gate}."));
    }

    let alert_payload = DispatchAlertInput {
        event_type: params
            .alert_event_type
            .unwrap_or_else(|| "AAEF_PROFILE_DOWNGRADE".to_string()),
        title: params
            .alert_title
            .unwrap_or_else(|| format!("Boundary Breach on {}", params.asset_code)),
        message: msg,
        severity: if is_high_severity_breach(params.severity) {
            "CRITICAL"
        } else {
            "WARNING"
        }
        .to_string(),
        entity_type: Some("AI_ASSET".to_string()),
        entity_id: Some(params.asset_id),
    };

    Ok(RecordBoundaryBreachResult {
        breach_id,
        severity: params.severity,
        description: desc,
        status: "OPEN".to_string(),
        occurred_at: params.occurred_at,
        reassigned_profile_name,
        profile_change,
        next_gate,
        alert_payload,
    })
}
