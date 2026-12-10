use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskAppetiteThresholds {
    pub max_acceptable_residual_score: i32,
    pub critical_threshold: i32,
    pub escalate_to_board_score: i32,
}

impl Default for RiskAppetiteThresholds {
    fn default() -> Self {
        Self {
            max_acceptable_residual_score: 12,
            critical_threshold: 16,
            escalate_to_board_score: 20,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskBand {
    Low,
    Moderate,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluatedRisk {
    pub inherent_score: i32,
    pub residual_score: i32,
    pub appetite_breached: bool,
    pub is_critical: bool,
    pub requires_board_escalation: bool,
    pub band: RiskBand,
    pub is_overdue_review: bool,
}

pub fn evaluate_risk_posture(
    inherent_likelihood: i32,
    inherent_impact: i32,
    residual_likelihood: i32,
    residual_impact: i32,
    review_date: Option<DateTime<Utc>>,
    status: Option<&str>,
    thresholds: RiskAppetiteThresholds,
    now: DateTime<Utc>,
) -> EvaluatedRisk {
    let inh_l = inherent_likelihood.clamp(1, 5);
    let inh_i = inherent_impact.clamp(1, 5);
    let res_l = residual_likelihood.clamp(1, 5);
    let res_i = residual_impact.clamp(1, 5);

    let inherent_score = inh_l * inh_i;
    let residual_score = res_l * res_i;

    let appetite_breached = residual_score > thresholds.max_acceptable_residual_score;
    let is_critical = residual_score >= thresholds.critical_threshold;
    let requires_board_escalation = residual_score >= thresholds.escalate_to_board_score;

    let band = if residual_score >= thresholds.critical_threshold {
        RiskBand::Critical
    } else if residual_score > thresholds.max_acceptable_residual_score {
        RiskBand::High
    } else if residual_score >= 6 {
        RiskBand::Moderate
    } else {
        RiskBand::Low
    };

    let is_overdue_review = if status != Some("CLOSED") {
        review_date.map(|r| r < now).unwrap_or(false)
    } else {
        false
    };

    EvaluatedRisk {
        inherent_score,
        residual_score,
        appetite_breached,
        is_critical,
        requires_board_escalation,
        band,
        is_overdue_review,
    }
}
