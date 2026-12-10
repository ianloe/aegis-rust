use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::models::{FrameDimension, MetricClassification};

#[derive(Debug, Clone)]
pub struct FrameScoreInput {
    pub dimension: FrameDimension,
    pub score: f64,
    pub metric_classification: MetricClassification,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameSummary {
    pub dimensions: HashMap<FrameDimension, f64>,
    pub overall_score: f64,
    pub activity_only_warning: bool,
}

const ALL_DIMENSIONS: [FrameDimension; 5] = [
    FrameDimension::Focus,
    FrameDimension::Roles,
    FrameDimension::Authority,
    FrameDimension::Metrics,
    FrameDimension::Evaluation,
];

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

pub fn compute_frame_summary(scores: &[FrameScoreInput]) -> FrameSummary {
    let mut buckets: HashMap<FrameDimension, Vec<f64>> = HashMap::new();
    for dim in ALL_DIMENSIONS {
        buckets.insert(dim, Vec::new());
    }

    let mut has_activity_metric = false;
    let mut has_outcome_metric = false;

    for s in scores {
        let clamped = s.score.clamp(0.0, 4.0);
        if let Some(b) = buckets.get_mut(&s.dimension) {
            b.push(clamped);
        }
        if s.dimension == FrameDimension::Metrics {
            match s.metric_classification {
                MetricClassification::Activity => has_activity_metric = true,
                MetricClassification::Outcome | MetricClassification::Both => {
                    has_outcome_metric = true;
                }
                MetricClassification::None => {}
            }
        }
    }

    let mut dimensions = HashMap::new();
    let mut sum_of_dim_averages = 0.0;
    let mut populated_dims = 0usize;

    for dim in ALL_DIMENSIONS {
        let vals = &buckets[&dim];
        if !vals.is_empty() {
            let avg = vals.iter().sum::<f64>() / (vals.len() as f64);
            let rounded = round2(avg);
            dimensions.insert(dim, rounded);
            sum_of_dim_averages += rounded;
            populated_dims += 1;
        } else {
            dimensions.insert(dim, 0.0);
        }
    }

    let overall_score = if populated_dims > 0 {
        round2(sum_of_dim_averages / (populated_dims as f64))
    } else {
        0.0
    };

    FrameSummary {
        dimensions,
        overall_score,
        activity_only_warning: has_activity_metric && !has_outcome_metric,
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleHealthResult {
    pub is_complete: bool,
    pub is_lapsed: bool,
    pub flags: Vec<String>,
}

pub fn evaluate_role_health(
    owner_id: Option<&str>,
    overseer_id: Option<&str>,
    escalation_path: Option<&str>,
    roles_last_reviewed_at: Option<DateTime<Utc>>,
    max_age_days: i64,
    now: DateTime<Utc>,
) -> RoleHealthResult {
    let mut flags = Vec::new();
    let has_owner = owner_id.map(|s| !s.trim().is_empty()).unwrap_or(false);
    let has_overseer = overseer_id.map(|s| !s.trim().is_empty()).unwrap_or(false);
    let has_esc = escalation_path
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);

    if !has_owner {
        flags.push("Missing accountable owner".to_string());
    }
    if !has_overseer {
        flags.push("Missing human overseer".to_string());
    }
    if !has_esc {
        flags.push("Missing escalation path".to_string());
    }

    let mut is_lapsed = false;
    match roles_last_reviewed_at {
        None => {
            is_lapsed = true;
            flags.push("Roles never reviewed".to_string());
        }
        Some(reviewed_at) => {
            let age_days = (now - reviewed_at).num_days();
            if age_days > max_age_days {
                is_lapsed = true;
                flags.push(format!(
                    "Roles review lapsed ({age_days} days > {max_age_days}d)"
                ));
            }
        }
    }

    RoleHealthResult {
        is_complete: has_owner && has_overseer && has_esc,
        is_lapsed,
        flags,
    }
}
