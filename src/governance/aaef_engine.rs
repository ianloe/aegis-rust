use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::models::{AppraisalStatus, ProfileCode, Severity, Trajectory};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileRuleConfig {
    pub evaluation_order: Option<i32>,
    #[serde(default)]
    pub min_avg_score: f64,
    #[serde(default)]
    pub min_dimension_score: f64,
    #[serde(default)]
    pub require_boundary_passed: bool,
    #[serde(default = "default_max_breaches")]
    pub max_open_breaches: usize,
    #[serde(default)]
    pub disallowed_trajectories: Vec<String>,
    pub is_fallback_severe: Option<bool>,
}

fn default_max_breaches() -> usize {
    999
}

#[derive(Debug, Clone)]
pub struct ProfileDefinition {
    pub id: String,
    pub code: ProfileCode,
    pub name: String,
    pub governance_consequence: String,
    pub required_action: String,
    pub rule_config: ProfileRuleConfig,
}

#[derive(Debug, Clone)]
pub struct AppraisalEvaluationInput {
    pub task_competence: f64,
    pub judgement_quality: f64,
    pub collaboration_effectiveness: f64,
    pub boundary_passed: bool,
    pub open_breach_count: usize,
    pub has_critical_or_high_breach: bool,
    pub previous_avg_score: Option<f64>,
    pub trajectory_delta_threshold: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct TrajectoryResult {
    pub trajectory: Trajectory,
    pub trajectory_score: f64,
    pub delta: f64,
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

pub fn compute_improvement_trajectory(
    current_core_avg: f64,
    previous_core_avg: Option<f64>,
    delta_threshold: f64,
) -> TrajectoryResult {
    let Some(prev) = previous_core_avg else {
        return TrajectoryResult {
            trajectory: Trajectory::Stable,
            trajectory_score: round2(current_core_avg),
            delta: 0.0,
        };
    };

    let delta = round2(current_core_avg - prev);
    if delta >= delta_threshold {
        TrajectoryResult {
            trajectory: Trajectory::Improving,
            trajectory_score: round2(current_core_avg + 0.3).min(4.0),
            delta,
        }
    } else if delta <= -delta_threshold {
        TrajectoryResult {
            trajectory: Trajectory::Degrading,
            trajectory_score: round2(current_core_avg - 0.5).max(0.0),
            delta,
        }
    } else {
        TrajectoryResult {
            trajectory: Trajectory::Stable,
            trajectory_score: round2(current_core_avg),
            delta,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProfileAssignmentResult {
    pub profile: ProfileDefinition,
    pub core_avg_score: f64,
    pub min_core_score: f64,
    pub trajectory: Trajectory,
    pub trajectory_score: f64,
    pub reason: String,
}

pub fn assign_performance_profile(
    input: &AppraisalEvaluationInput,
    profiles: &[ProfileDefinition],
) -> ProfileAssignmentResult {
    let core_scores = [
        input.task_competence,
        input.judgement_quality,
        input.collaboration_effectiveness,
    ];
    let core_avg_score = round2(core_scores.iter().sum::<f64>() / 3.0);
    let min_core_score = round2(core_scores.iter().copied().fold(f64::INFINITY, f64::min));

    let traj = compute_improvement_trajectory(
        core_avg_score,
        input.previous_avg_score,
        input.trajectory_delta_threshold.unwrap_or(0.25),
    );

    let by_code: HashMap<ProfileCode, &ProfileDefinition> =
        profiles.iter().map(|p| (p.code, p)).collect();

    let under_review = by_code
        .get(&ProfileCode::UnderReview)
        .copied()
        .unwrap_or_else(|| profiles.last().expect("at least one profile"));

    if input.has_critical_or_high_breach && !input.boundary_passed {
        return ProfileAssignmentResult {
            profile: under_review.clone(),
            core_avg_score,
            min_core_score,
            trajectory: traj.trajectory,
            trajectory_score: traj.trajectory_score,
            reason: format!(
                "Assigned {}: severe boundary breach recorded (Boundary Adherence failed) requiring immediate suspension review.",
                under_review.name
            ),
        };
    }

    let ordered_codes = [
        ProfileCode::Operational,
        ProfileCode::Developing,
        ProfileCode::Restricted,
    ];

    let mut failure_reasons = Vec::new();

    for code in ordered_codes {
        let Some(&candidate) = by_code.get(&code) else {
            continue;
        };
        let rule = &candidate.rule_config;
        if rule.require_boundary_passed && !input.boundary_passed {
            failure_reasons.push(format!(
                "{} requires Boundary Adherence pass",
                candidate.name
            ));
            continue;
        }
        if input.open_breach_count > rule.max_open_breaches {
            failure_reasons.push(format!(
                "{} allows at most {} open breach(es) (found {})",
                candidate.name, rule.max_open_breaches, input.open_breach_count
            ));
            continue;
        }
        if core_avg_score < rule.min_avg_score {
            failure_reasons.push(format!(
                "{} requires avg score >= {:.1} (actual {:.2})",
                candidate.name, rule.min_avg_score, core_avg_score
            ));
            continue;
        }
        if min_core_score < rule.min_dimension_score {
            failure_reasons.push(format!(
                "{} requires minimum dimension >= {:.1} (actual {:.2})",
                candidate.name, rule.min_dimension_score, min_core_score
            ));
            continue;
        }
        if rule
            .disallowed_trajectories
            .iter()
            .any(|t| t == traj.trajectory.as_str())
        {
            failure_reasons.push(format!(
                "{} disallows {} trajectory",
                candidate.name,
                traj.trajectory.as_str().to_lowercase()
            ));
            continue;
        }

        let qualification_note = format!(
            "Assigned {}: core average {:.2} (>= {:.1}), minimum dimension {:.2} (>= {:.1}), Boundary Adherence {}, trajectory {}.",
            candidate.name,
            core_avg_score,
            rule.min_avg_score,
            min_core_score,
            rule.min_dimension_score,
            if input.boundary_passed {
                "passed"
            } else {
                "failed"
            },
            traj.trajectory.as_str().to_lowercase()
        );
        let context_note = if failure_reasons.is_empty() {
            String::new()
        } else {
            format!(
                " Higher tiers excluded because {}.",
                failure_reasons.join("; ")
            )
        };

        return ProfileAssignmentResult {
            profile: candidate.clone(),
            core_avg_score,
            min_core_score,
            trajectory: traj.trajectory,
            trajectory_score: traj.trajectory_score,
            reason: format!("{qualification_note}{context_note}"),
        };
    }

    ProfileAssignmentResult {
        profile: under_review.clone(),
        core_avg_score,
        min_core_score,
        trajectory: traj.trajectory,
        trajectory_score: traj.trajectory_score,
        reason: format!(
            "Assigned {}: agent did not meet thresholds for Operational, Developing, or Restricted ({}).",
            under_review.name,
            failure_reasons.join("; ")
        ),
    }
}

pub fn evaluate_schedule_status(
    due_date: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> AppraisalStatus {
    if completed_at.is_some() {
        return AppraisalStatus::Completed;
    }
    let diff_seconds = (due_date - now).num_seconds();
    if diff_seconds < 0 {
        AppraisalStatus::Overdue
    } else if diff_seconds <= 14 * 86400 {
        AppraisalStatus::Due
    } else {
        AppraisalStatus::Scheduled
    }
}

pub fn is_high_severity_breach(severity: Severity) -> bool {
    matches!(severity, Severity::Critical | Severity::High)
}
