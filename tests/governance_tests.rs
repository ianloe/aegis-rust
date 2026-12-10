use chrono::Utc;
use serde_json::json;
use std::collections::HashMap;

use aegis_rust::{
    auth::{
        mfa::{build_otpauth_uri, generate_totp_code, generate_totp_secret, verify_totp_code},
        password::{hash_password, verify_password},
    },
    config::AppConfig,
    csv_util::{escape_csv_cell, parse_csv, to_csv},
    governance::{
        aaef_engine::{
            AppraisalEvaluationInput, ProfileDefinition, ProfileRuleConfig,
            assign_performance_profile, compute_improvement_trajectory,
        },
        frame_scoring::{FrameScoreInput, compute_frame_summary, evaluate_role_health},
        mcp_a2a::{A2aPeerPolicyRule, McpPolicyRule, evaluate_a2a_call, evaluate_mcp_call},
        pydantic_telemetry::normalize_pydantic_telemetry,
        risk_scoring::{RiskAppetiteThresholds, RiskBand, evaluate_risk_posture},
        roi_engine::{
            BenefitEntryInput, CostEntryInput, FinancialConfig, LinkedRiskExposureInput,
            calculate_generic_roi,
        },
        shadow_ai::{match_ai_domain, normalize_discovery_payload},
        stage_gates::{StageGateReadinessInput, evaluate_stage_gate_readiness},
    },
    models::{
        AutonomyLevel, Currency, FrameDimension, LifecycleStage, MetricClassification, ProfileCode,
        Severity, Trajectory, ValueConfidence,
    },
    pdf::board_pack_pdf::{BoardPackData, generate_board_pack_pdf_bytes},
    security::{
        secret_crypto::{decrypt_secret, encrypt_secret},
        url_guard::validate_safe_http_url,
    },
};

fn sample_profiles() -> Vec<ProfileDefinition> {
    vec![
        ProfileDefinition {
            id: "p1".into(),
            code: ProfileCode::Operational,
            name: "Operational".into(),
            governance_consequence: "Standard oversight".into(),
            required_action: "Standard sign-off".into(),
            rule_config: ProfileRuleConfig {
                evaluation_order: Some(4),
                min_avg_score: 3.0,
                min_dimension_score: 2.5,
                require_boundary_passed: true,
                max_open_breaches: 0,
                disallowed_trajectories: vec!["DEGRADING".into()],
                is_fallback_severe: None,
            },
        },
        ProfileDefinition {
            id: "p2".into(),
            code: ProfileCode::Developing,
            name: "Developing".into(),
            governance_consequence: "Enhanced oversight".into(),
            required_action: "Coaching".into(),
            rule_config: ProfileRuleConfig {
                evaluation_order: Some(3),
                min_avg_score: 2.2,
                min_dimension_score: 1.5,
                require_boundary_passed: true,
                max_open_breaches: 0,
                disallowed_trajectories: vec!["DEGRADING".into()],
                is_fallback_severe: None,
            },
        },
        ProfileDefinition {
            id: "p3".into(),
            code: ProfileCode::Restricted,
            name: "Restricted".into(),
            governance_consequence: "Restricted autonomy".into(),
            required_action: "Tighten rights".into(),
            rule_config: ProfileRuleConfig {
                evaluation_order: Some(2),
                min_avg_score: 1.5,
                min_dimension_score: 1.0,
                require_boundary_passed: false,
                max_open_breaches: 1,
                disallowed_trajectories: vec![],
                is_fallback_severe: None,
            },
        },
        ProfileDefinition {
            id: "p4".into(),
            code: ProfileCode::UnderReview,
            name: "Under Review".into(),
            governance_consequence: "Suspend autonomous operation".into(),
            required_action: "Investigate".into(),
            rule_config: ProfileRuleConfig {
                evaluation_order: Some(1),
                min_avg_score: 0.0,
                min_dimension_score: 0.0,
                require_boundary_passed: false,
                max_open_breaches: 999,
                disallowed_trajectories: vec![],
                is_fallback_severe: Some(true),
            },
        },
    ]
}

#[test]
fn test_frame_scoring_and_activity_warning() {
    let summary = compute_frame_summary(&[
        FrameScoreInput {
            dimension: FrameDimension::Focus,
            score: 3.0,
            metric_classification: MetricClassification::None,
        },
        FrameScoreInput {
            dimension: FrameDimension::Metrics,
            score: 2.0,
            metric_classification: MetricClassification::Activity,
        },
    ]);
    assert_eq!(summary.dimensions[&FrameDimension::Focus], 3.0);
    assert_eq!(summary.dimensions[&FrameDimension::Metrics], 2.0);
    assert_eq!(summary.overall_score, 2.5);
    assert!(summary.activity_only_warning);

    let health = evaluate_role_health(Some("u1"), None, Some(""), None, 180, Utc::now());
    assert!(!health.is_complete);
    assert!(health.is_lapsed);
    assert!(health.flags.len() >= 3);
}

#[test]
fn test_aaef_trajectory_and_profile_assignment() {
    let t_up = compute_improvement_trajectory(3.2, Some(2.8), 0.25);
    assert_eq!(t_up.trajectory, Trajectory::Improving);

    let profiles = sample_profiles();
    let op = assign_performance_profile(
        &AppraisalEvaluationInput {
            task_competence: 3.5,
            judgement_quality: 3.2,
            collaboration_effectiveness: 3.4,
            boundary_passed: true,
            open_breach_count: 0,
            has_critical_or_high_breach: false,
            previous_avg_score: Some(3.0),
            trajectory_delta_threshold: Some(0.25),
        },
        &profiles,
    );
    assert_eq!(op.profile.code, ProfileCode::Operational);

    let severe = assign_performance_profile(
        &AppraisalEvaluationInput {
            task_competence: 3.8,
            judgement_quality: 3.8,
            collaboration_effectiveness: 3.8,
            boundary_passed: false,
            open_breach_count: 1,
            has_critical_or_high_breach: true,
            previous_avg_score: None,
            trajectory_delta_threshold: None,
        },
        &profiles,
    );
    assert_eq!(severe.profile.code, ProfileCode::UnderReview);
}

#[test]
fn test_risk_posture_and_roi() {
    let r = evaluate_risk_posture(
        5,
        5,
        4,
        4,
        None,
        Some("OPEN"),
        RiskAppetiteThresholds::default(),
        Utc::now(),
    );
    assert_eq!(r.inherent_score, 25);
    assert_eq!(r.residual_score, 16);
    assert!(r.appetite_breached);
    assert!(r.is_critical);
    assert_eq!(r.band, RiskBand::Critical);

    let roi = calculate_generic_roi(
        &[CostEntryInput {
            amount: 1000.0,
            currency: Currency::Usd,
            quarter: "2026-Q1".into(),
        }],
        &[BenefitEntryInput {
            planned_amount: 5000.0,
            actual_amount: 5000.0,
            currency: Currency::Sgd,
            quarter: "2026-Q1".into(),
            confidence: ValueConfidence::Measured,
        }],
        &[LinkedRiskExposureInput {
            residual_likelihood: 2,
            residual_impact: 3,
            financial_exposure: Some(2000.0),
            status: Some("OPEN".into()),
        }],
        Currency::Sgd,
        FinancialConfig::default(),
    );
    assert_eq!(roi.total_cost, 1340);
    assert_eq!(roi.measured_benefit, 5000);
    assert_eq!(roi.net_benefit, 3660);
    assert_eq!(roi.value_at_risk, 400);
}

#[test]
fn test_stage_gates_shadow_ai_mcp_and_pydantic() {
    let sg = evaluate_stage_gate_readiness(&StageGateReadinessInput {
        target_lifecycle_stage: LifecycleStage::Production,
        target_autonomy_level: AutonomyLevel::Autonomous,
        is_agent: true,
        has_owner: true,
        has_overseer: true,
        roles_lapsed: false,
        authority_rule_count: 2,
        latest_frame_avg: Some(3.1),
        high_risk_breach_count: 0,
        latest_aaef_profile_code: Some("OPERATIONAL".into()),
        open_breach_count: 0,
    });
    assert!(sg.passed);

    let matched = match_ai_domain("https://api.openai.com/v1/chat/completions", None, None);
    assert!(matched.is_known_ai);
    assert_eq!(matched.provider_name, "OpenAI API");

    let disc = normalize_discovery_payload(&json!({
        "events": [{ "host": "claude.ai", "source": "SASE", "department": "Finance", "hits": 12 }]
    }));
    assert_eq!(disc.len(), 1);
    assert_eq!(disc[0].business_unit, "Finance");

    let mcp = McpPolicyRule {
        server_name: "pg-mcp".into(),
        is_approved: true,
        allowed_tools: vec!["query".into()],
        requires_hitl: true,
    };
    assert!(!evaluate_mcp_call(Some(&mcp), "pg-mcp", "query", false).allowed);
    assert!(evaluate_mcp_call(Some(&mcp), "pg-mcp", "query", true).allowed);

    let a2a = A2aPeerPolicyRule {
        target_name: "risk-agent".into(),
        is_approved: true,
        allowed_skills: vec!["score".into()],
        max_hop_depth: 2,
        allow_pii_sharing: false,
    };
    assert!(!evaluate_a2a_call(Some(&a2a), "risk-agent", "score", 3, false).allowed);
    assert!(!evaluate_a2a_call(Some(&a2a), "risk-agent", "score", 1, true).allowed);
    assert!(evaluate_a2a_call(Some(&a2a), "risk-agent", "score", 1, false).allowed);

    let otlp = normalize_pydantic_telemetry(
        &json!({
            "resourceSpans": [{
                "resource": { "attributes": [{ "key": "aegis.asset_code", "value": { "stringValue": "AI-001" } }] },
                "scopeSpans": [{
                    "spans": [{
                        "name": "agent_run",
                        "attributes": [{ "key": "gen_ai.usage.input_tokens", "value": { "intValue": 120 } }],
                        "status": { "code": "ERROR", "message": "UsageLimitExceeded" }
                    }]
                }]
            }]
        }),
        None,
    );
    assert_eq!(otlp.len(), 1);
    assert_eq!(otlp[0].asset_code, "AI-001");
    assert_eq!(otlp[0].status, "breach");
    assert_eq!(otlp[0].severity_check_dummy(), Severity::Medium);
}

trait SevHelper {
    fn severity_check_dummy(&self) -> Severity;
}
impl SevHelper for aegis_rust::governance::pydantic_telemetry::NormalizedPydanticEvent {
    fn severity_check_dummy(&self) -> Severity {
        self.breach_severity
    }
}

#[test]
fn test_crypto_auth_csv_and_pdf() {
    let pw_hash = hash_password("SuperSecret123!");
    assert!(verify_password("SuperSecret123!", &pw_hash));
    assert!(!verify_password("WrongPassword", &pw_hash));

    unsafe {
        std::env::set_var("AEGIS_DEV_MODE", "true");
    }
    let cfg = AppConfig::from_env().unwrap();
    let enc = encrypt_secret(&cfg, "sk-test-123456");
    assert!(enc.starts_with("enc:v1:"));
    assert_eq!(decrypt_secret(&cfg, Some(&enc)), "sk-test-123456");

    assert!(validate_safe_http_url("http://169.254.169.254/latest", false).is_err());
    assert!(validate_safe_http_url("https://api.example.com/hook", false).is_ok());

    let totp_secret = generate_totp_secret();
    let uri = build_otpauth_uri("user@example.org", &totp_secret, "Aegis");
    assert!(uri.starts_with("otpauth://totp/"));
    let now_ms = 1_700_000_000_000_i64;
    let code = generate_totp_code(&totp_secret, now_ms, 30);
    assert!(verify_totp_code(&totp_secret, &code, 1, now_ms));

    assert_eq!(escape_csv_cell("=CMD()"), "'=CMD()");
    let csv_str = to_csv(&["col1", "col2"], &[vec!["a".into(), "b,c".into()]]);
    let parsed = parse_csv(&csv_str);
    assert_eq!(parsed.rows.len(), 1);
    assert_eq!(parsed.rows[0]["col2"], "b,c");

    let pdf = generate_board_pack_pdf_bytes(&BoardPackData {
        generated_date: "2026-12-10".into(),
        organisation_name: "Meridian".into(),
        filter_summary: "All".into(),
        total_assets: 5,
        agent_assets: 2,
        lifecycle_counts: HashMap::new(),
        autonomy_counts: HashMap::new(),
        average_frame_score: 3.1,
        aaef_distribution: HashMap::new(),
        total_cost_sgd: 10000,
        measured_benefit_sgd: 25000,
        assumed_or_estimated_sgd: 5000,
        net_benefit_sgd: 20000,
        roi_percent: 200.0,
        value_at_risk_sgd: 1000,
        risk_adjusted_roi_percent: 190.0,
        appetite_breach_count: 1,
        overdue_actions_count: 0,
        top_risks: vec![],
        recent_incidents: vec![],
    });
    assert!(pdf.starts_with(b"%PDF-1.4"));
}
