use serde::{Deserialize, Serialize};

use crate::models::{AutonomyLevel, LifecycleStage};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StageGateCheck {
    pub key: String,
    pub label: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct StageGateReadinessInput {
    pub target_lifecycle_stage: LifecycleStage,
    pub target_autonomy_level: AutonomyLevel,
    pub is_agent: bool,
    pub has_owner: bool,
    pub has_overseer: bool,
    pub roles_lapsed: bool,
    pub authority_rule_count: usize,
    pub latest_frame_avg: Option<f64>,
    pub high_risk_breach_count: usize,
    pub latest_aaef_profile_code: Option<String>,
    pub open_breach_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StageGateReadinessResult {
    pub passed: bool,
    pub checks: Vec<StageGateCheck>,
}

pub fn evaluate_stage_gate_readiness(input: &StageGateReadinessInput) -> StageGateReadinessResult {
    let mut checks = vec![
        StageGateCheck {
            key: "ROLES".to_string(),
            label: "Named Accountable Owner & Human Overseer".to_string(),
            passed: input.has_owner && input.has_overseer && !input.roles_lapsed,
            detail: if !input.has_owner || !input.has_overseer {
                "Missing Accountable Owner or Human Overseer.".to_string()
            } else if input.roles_lapsed {
                "Role accountability review has lapsed.".to_string()
            } else {
                "Accountable Owner and Human Overseer are active and current.".to_string()
            },
        },
        StageGateCheck {
            key: "AUTHORITY".to_string(),
            label: "FRAME Authority Matrix Defined".to_string(),
            passed: input.authority_rule_count > 0,
            detail: if input.authority_rule_count > 0 {
                format!(
                    "{} decision-right rule(s) recorded.",
                    input.authority_rule_count
                )
            } else {
                "No decision-right rules defined in the Authority Matrix.".to_string()
            },
        },
        StageGateCheck {
            key: "RISK_APPETITE".to_string(),
            label: "No Open Risks Above Appetite".to_string(),
            passed: input.high_risk_breach_count == 0,
            detail: if input.high_risk_breach_count == 0 {
                "All open risks are within Risk Appetite.".to_string()
            } else {
                format!(
                    "{} open risk(s) currently breach Risk Appetite.",
                    input.high_risk_breach_count
                )
            },
        },
    ];

    if matches!(
        input.target_lifecycle_stage,
        LifecycleStage::Production | LifecycleStage::Pilot
    ) {
        let min_frame = if input.target_lifecycle_stage == LifecycleStage::Production {
            2.0
        } else {
            1.5
        };
        let frame_ok = input
            .latest_frame_avg
            .map(|v| v >= min_frame)
            .unwrap_or(false);
        checks.push(StageGateCheck {
            key: "FRAME_MATURITY".to_string(),
            label: format!("Minimum FRAME Maturity ({min_frame:.1} / 4.0)"),
            passed: frame_ok,
            detail: match input.latest_frame_avg {
                None => "No FRAME assessment recorded yet.".to_string(),
                Some(v) => {
                    format!("Latest FRAME average is {v:.2} / 4.00 (required >= {min_frame:.1}).")
                }
            },
        });
    }

    if input.is_agent
        && (input.target_autonomy_level == AutonomyLevel::Autonomous
            || input.target_lifecycle_stage == LifecycleStage::Production)
    {
        let allowed_profiles: &[&str] = if input.target_autonomy_level == AutonomyLevel::Autonomous
        {
            &["OPERATIONAL"]
        } else {
            &["OPERATIONAL", "DEVELOPING"]
        };
        let profile_ok = input
            .latest_aaef_profile_code
            .as_deref()
            .map(|c| allowed_profiles.contains(&c))
            .unwrap_or(false)
            && input.open_breach_count == 0;

        checks.push(StageGateCheck {
            key: "AAEF_PROFILE".to_string(),
            label: if input.target_autonomy_level == AutonomyLevel::Autonomous {
                "AAEF Profile Operational with Zero Open Breaches".to_string()
            } else {
                "AAEF Profile Operational or Developing".to_string()
            },
            passed: profile_ok,
            detail: match input.latest_aaef_profile_code.as_deref() {
                None => "No AAEF appraisal recorded yet.".to_string(),
                Some(code) => format!(
                    "Current profile: {code}, Open boundary breaches: {}.",
                    input.open_breach_count
                ),
            },
        });
    }

    let passed = checks.iter().all(|c| c.passed);
    StageGateReadinessResult { passed, checks }
}
