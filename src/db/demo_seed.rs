use rand::RngCore;
use serde_json::json;
use sqlx::PgPool;

use crate::auth::password::hash_password;

fn random_demo_password_hash() -> String {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    hash_password(&format!("Demo!{}", hex::encode(bytes)))
}

async fn ensure_demo_user(
    pool: &PgPool,
    email: &str,
    name: &str,
    role_code: &str,
    bu_id: Option<&str>,
) -> anyhow::Result<String> {
    if let Some((id,)) = sqlx::query_as::<_, (String,)>(r#"SELECT id FROM "User" WHERE email = $1"#)
        .bind(email)
        .fetch_optional(pool)
        .await?
    {
        return Ok(id);
    }
    let role_id: (String,) = sqlx::query_as(r#"SELECT id FROM "Role" WHERE code::text = $1"#)
        .bind(role_code)
        .fetch_one(pool)
        .await?;
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "User"
          (id, email, name, "passwordHash", "roleId", "businessUnitId", "isActive", "sessionVersion", "mustChangePassword", "createdAt", "updatedAt")
        VALUES ($1, $2, $3, $4, $5, $6, true, 1, false, NOW(), NOW())
        "#,
    )
    .bind(&id)
    .bind(email)
    .bind(name)
    .bind(random_demo_password_hash())
    .bind(&role_id.0)
    .bind(bu_id)
    .execute(pool)
    .await?;
    Ok(id)
}

pub async fn seed_demo_data(pool: &PgPool) -> anyhow::Result<()> {
    let bu_sg_corp: Option<(String,)> =
        sqlx::query_as(r#"SELECT id FROM "BusinessUnit" WHERE code = 'SG-CORP'"#)
            .fetch_optional(pool)
            .await?;
    let bu_sg_risk: Option<(String,)> =
        sqlx::query_as(r#"SELECT id FROM "BusinessUnit" WHERE code = 'SG-RISK'"#)
            .fetch_optional(pool)
            .await?;
    let bu_my_dig: Option<(String,)> =
        sqlx::query_as(r#"SELECT id FROM "BusinessUnit" WHERE code = 'MY-DIG'"#)
            .fetch_optional(pool)
            .await?;

    let (Some((bu_corp,)), Some((bu_risk,)), Some((bu_my,))) = (bu_sg_corp, bu_sg_risk, bu_my_dig)
    else {
        anyhow::bail!("Reference BusinessUnits must be seeded before demo data.");
    };

    let gov_id = ensure_demo_user(
        pool,
        "governance.office@aegis-demo.local",
        "Elena Tan (Governance Office)",
        "GOVERNANCE_OFFICE",
        Some(&bu_risk),
    )
    .await?;
    let owner_sg_id = ensure_demo_user(
        pool,
        "owner.sg@aegis-demo.local",
        "Marcus Lim (SG Asset Owner)",
        "ASSET_OWNER",
        Some(&bu_corp),
    )
    .await?;
    let owner_my_id = ensure_demo_user(
        pool,
        "owner.my@aegis-demo.local",
        "Aisha Rahman (MY Asset Owner)",
        "ASSET_OWNER",
        Some(&bu_my),
    )
    .await?;
    let assessor_id = ensure_demo_user(
        pool,
        "assessor@aegis-demo.local",
        "David Chen (Lead Assessor)",
        "ASSESSOR",
        Some(&bu_risk),
    )
    .await?;
    let _exec_id = ensure_demo_user(
        pool,
        "executive@aegis-demo.local",
        "Sophia Ng (CRO)",
        "EXECUTIVE",
        None,
    )
    .await?;
    let _auditor_id = ensure_demo_user(
        pool,
        "auditor@aegis-demo.local",
        "Kenji Sato (Internal Audit)",
        "AUDITOR",
        None,
    )
    .await?;

    struct DemoAsset<'a> {
        code: &'a str,
        name: &'a str,
        desc: &'a str,
        atype: &'a str,
        bu: &'a str,
        country: &'a str,
        owner: &'a str,
        overseer: Option<&'a str>,
        stage: &'a str,
        autonomy: &'a str,
        sens: &'a str,
        sourcing: &'a str,
        vendor: Option<&'a str>,
        is_agent: bool,
        gate: &'a str,
        gate_reason: Option<&'a str>,
        budget: f64,
    }

    let assets = [
        DemoAsset {
            code: "AI-001",
            name: "Treasury FX Copilot",
            desc: "Assists treasury analysts with FX exposure summaries and hedging notes.",
            atype: "COPILOT",
            bu: &bu_corp,
            country: "Singapore",
            owner: &owner_sg_id,
            overseer: Some(&gov_id),
            stage: "PRODUCTION",
            autonomy: "ASSISTIVE",
            sens: "CONFIDENTIAL",
            sourcing: "VENDOR",
            vendor: Some("Anthropic Enterprise"),
            is_agent: false,
            gate: "ALLOW",
            gate_reason: None,
            budget: 45000.0,
        },
        DemoAsset {
            code: "AI-002",
            name: "MAS Regulatory Policy RAG",
            desc: "Retrieval-augmented assistant answering internal compliance queries against MAS notices.",
            atype: "RAG_ASSISTANT",
            bu: &bu_risk,
            country: "Singapore",
            owner: &owner_sg_id,
            overseer: Some(&gov_id),
            stage: "PRODUCTION",
            autonomy: "ASSISTIVE",
            sens: "INTERNAL",
            sourcing: "IN_HOUSE",
            vendor: None,
            is_agent: false,
            gate: "ALLOW",
            gate_reason: None,
            budget: 32000.0,
        },
        DemoAsset {
            code: "AI-003",
            name: "AML Alert Triage Agent",
            desc: "Autonomous transaction-monitoring triage agent drafting SAR pre-narratives.",
            atype: "AUTONOMOUS_AGENT",
            bu: &bu_risk,
            country: "Singapore",
            owner: &owner_sg_id,
            overseer: Some(&gov_id),
            stage: "PRODUCTION",
            autonomy: "HUMAN_ON_THE_LOOP",
            sens: "RESTRICTED",
            sourcing: "VENDOR",
            vendor: Some("OpenAI Enterprise"),
            is_agent: true,
            gate: "ALLOW",
            gate_reason: None,
            budget: 95000.0,
        },
        DemoAsset {
            code: "AI-004",
            name: "SME Credit Underwriting Agent",
            desc: "Agentic credit memo generator & cashflow ratio verifier for SME lending.",
            atype: "AUTONOMOUS_AGENT",
            bu: &bu_corp,
            country: "Singapore",
            owner: &owner_sg_id,
            overseer: Some(&gov_id),
            stage: "PILOT",
            autonomy: "HUMAN_IN_THE_LOOP",
            sens: "RESTRICTED",
            sourcing: "VENDOR",
            vendor: Some("FinCredit AI Ltd"),
            is_agent: true,
            gate: "RESTRICTED",
            gate_reason: Some("Pending quarterly hallucination benchmark remediation"),
            budget: 78000.0,
        },
        DemoAsset {
            code: "AI-005",
            name: "Customer Onboarding KYC Workflow",
            desc: "Automated document OCR, sanctions screening, and e-KYC extraction pipeline.",
            atype: "VENDOR_FEATURE",
            bu: &bu_my,
            country: "Malaysia",
            owner: &owner_my_id,
            overseer: Some(&gov_id),
            stage: "PRODUCTION",
            autonomy: "HUMAN_IN_THE_LOOP",
            sens: "RESTRICTED",
            sourcing: "VENDOR",
            vendor: Some("VeritasID Cloud"),
            is_agent: false,
            gate: "ALLOW",
            gate_reason: None,
            budget: 54000.0,
        },
        DemoAsset {
            code: "AI-006",
            name: "IT ServiceDesk Auto-Resolver",
            desc: "Autonomous L1 IT ticket triage and password/access workflow executor.",
            atype: "AUTONOMOUS_AGENT",
            bu: &bu_corp,
            country: "Singapore",
            owner: &owner_sg_id,
            overseer: Some(&gov_id),
            stage: "PRODUCTION",
            autonomy: "AUTONOMOUS",
            sens: "INTERNAL",
            sourcing: "IN_HOUSE",
            vendor: None,
            is_agent: true,
            gate: "ALLOW",
            gate_reason: None,
            budget: 41000.0,
        },
        DemoAsset {
            code: "AI-007",
            name: "Retail Fraud Scoring Service",
            desc: "Real-time card-not-present anomaly scoring model serving payment gateways.",
            atype: "MODEL",
            bu: &bu_my,
            country: "Malaysia",
            owner: &owner_my_id,
            overseer: Some(&gov_id),
            stage: "PRODUCTION",
            autonomy: "HUMAN_ON_THE_LOOP",
            sens: "RESTRICTED",
            sourcing: "IN_HOUSE",
            vendor: None,
            is_agent: false,
            gate: "ALLOW",
            gate_reason: None,
            budget: 62000.0,
        },
        DemoAsset {
            code: "AI-008",
            name: "Unapproved Marketing Copy Agent",
            desc: "Social campaign drafting agent suspended pending PDPA data-flow review.",
            atype: "AUTONOMOUS_AGENT",
            bu: &bu_my,
            country: "Malaysia",
            owner: &owner_my_id,
            overseer: None,
            stage: "PILOT",
            autonomy: "HUMAN_IN_THE_LOOP",
            sens: "CONFIDENTIAL",
            sourcing: "VENDOR",
            vendor: Some("PromoGen SaaS"),
            is_agent: true,
            gate: "SUSPENDED",
            gate_reason: Some("Boundary breach: unredacted customer PII sent to external endpoint"),
            budget: 18000.0,
        },
        DemoAsset {
            code: "AI-009",
            name: "Trade Surveillance Voice NLP",
            desc: "ASR + intent classifier monitoring dealer-desk voice recordings.",
            atype: "MODEL",
            bu: &bu_risk,
            country: "Singapore",
            owner: &owner_sg_id,
            overseer: Some(&gov_id),
            stage: "PILOT",
            autonomy: "ASSISTIVE",
            sens: "RESTRICTED",
            sourcing: "VENDOR",
            vendor: Some("Deepgram / Internal"),
            is_agent: false,
            gate: "ALLOW",
            gate_reason: None,
            budget: 50000.0,
        },
        DemoAsset {
            code: "AI-010",
            name: "HR Policy & Benefits Assistant",
            desc: "Internal Q&A bot for leave, medical claims, and Singapore/Malaysia labour policies.",
            atype: "RAG_ASSISTANT",
            bu: &bu_corp,
            country: "Singapore",
            owner: &owner_sg_id,
            overseer: Some(&gov_id),
            stage: "PRODUCTION",
            autonomy: "ASSISTIVE",
            sens: "INTERNAL",
            sourcing: "IN_HOUSE",
            vendor: None,
            is_agent: false,
            gate: "ALLOW",
            gate_reason: None,
            budget: 21000.0,
        },
        DemoAsset {
            code: "AI-011",
            name: "Vendor Contract Redline Copilot",
            desc: "Legal procurement copilot flagging non-standard indemnity and AI liability clauses.",
            atype: "COPILOT",
            bu: &bu_risk,
            country: "Singapore",
            owner: &owner_sg_id,
            overseer: Some(&gov_id),
            stage: "PILOT",
            autonomy: "ASSISTIVE",
            sens: "CONFIDENTIAL",
            sourcing: "VENDOR",
            vendor: Some("LexClause AI"),
            is_agent: false,
            gate: "ALLOW",
            gate_reason: None,
            budget: 29000.0,
        },
        DemoAsset {
            code: "AI-012",
            name: "MY Wealth Portfolio Explainer",
            desc: "Drafts client-friendly quarterly portfolio commentary for relationship managers.",
            atype: "COPILOT",
            bu: &bu_my,
            country: "Malaysia",
            owner: &owner_my_id,
            overseer: Some(&gov_id),
            stage: "IDEA",
            autonomy: "ASSISTIVE",
            sens: "CONFIDENTIAL",
            sourcing: "VENDOR",
            vendor: Some("Google Vertex AI"),
            is_agent: false,
            gate: "ALLOW",
            gate_reason: None,
            budget: 15000.0,
        },
    ];

    let mut asset_ids = Vec::new();
    for a in &assets {
        let existing: Option<(String,)> =
            sqlx::query_as(r#"SELECT id FROM "AIAsset" WHERE "assetCode" = $1"#)
                .bind(a.code)
                .fetch_optional(pool)
                .await?;
        if let Some((id,)) = existing {
            asset_ids.push((a.code.to_string(), id));
            continue;
        }
        let id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            r#"
            INSERT INTO "AIAsset"
              (id, "assetCode", name, description, "assetType", "businessUnitId", country,
               "ownerId", "overseerId", "escalationPath", "lifecycleStage", "autonomyLevel",
               "dataSensitivity", jurisdictions, "sourcingType", "vendorName", "isAgent",
               "runtimeGateStatus", "runtimeGateReason", "quarterlyBudgetAmount", "quarterlyBudgetCurrency",
               "rolesLastReviewedAt", "createdAt", "updatedAt")
            VALUES ($1, $2, $3, $4, $5::"AssetType", $6, $7, $8, $9,
                    'Asset Owner -> Governance Office -> Risk Committee',
                    $10::"LifecycleStage", $11::"AutonomyLevel", $12::"DataSensitivity",
                    $13, $14::"SourcingType", $15, $16, $17::"RuntimeGateStatus", $18, $19, 'SGD',
                    NOW() - INTERVAL '30 days', NOW(), NOW())
            "#,
        )
        .bind(&id)
        .bind(a.code)
        .bind(a.name)
        .bind(a.desc)
        .bind(a.atype)
        .bind(a.bu)
        .bind(a.country)
        .bind(a.owner)
        .bind(a.overseer)
        .bind(a.stage)
        .bind(a.autonomy)
        .bind(a.sens)
        .bind(vec![a.country.to_string()])
        .bind(a.sourcing)
        .bind(a.vendor)
        .bind(a.is_agent)
        .bind(a.gate)
        .bind(a.gate_reason)
        .bind(a.budget)
        .execute(pool)
        .await?;
        asset_ids.push((a.code.to_string(), id));
    }

    let id_of = |code: &str| -> String {
        asset_ids
            .iter()
            .find(|(c, _)| c == code)
            .map(|(_, id)| id.clone())
            .unwrap()
    };

    // 2. Authority Rules for key assets
    let auth_rules = [
        (
            "AI-003",
            "HUMAN_CONFIRMED",
            "Triage AML Alerts & Draft SARs",
            "Cannot file SARs or freeze accounts autonomously; max SGD 10k impact",
        ),
        (
            "AI-004",
            "HUMAN_CONFIRMED",
            "Generate SME Credit Memo Drafts",
            "Cannot approve credit limits above SGD 50k without human credit officer sign-off",
        ),
        (
            "AI-006",
            "AUTONOMOUS",
            "Execute L1 Password Resets & Group Sync",
            "Cannot grant privileged IAM or production DB roles",
        ),
        (
            "AI-008",
            "OUT_OF_SCOPE",
            "Draft Campaign Copy for Internal Review",
            "Cannot publish external posts or process customer PII",
        ),
    ];
    for (code, decision_type, scope, conditions) in auth_rules {
        let aid = id_of(code);
        let exists: (i64,) =
            sqlx::query_as(r#"SELECT COUNT(*) FROM "AuthorityRule" WHERE "assetId" = $1"#)
                .bind(&aid)
                .fetch_one(pool)
                .await?;
        if exists.0 == 0 {
            sqlx::query(
                r#"
                INSERT INTO "AuthorityRule"
                  (id, "assetId", version, "decisionType", "scopeDescription", conditions, "effectiveFrom", "isActive", "createdById", "createdAt")
                VALUES ($1, $2, 1, $3::"AuthorityDecisionType", $4, $5, NOW(), true, $6, NOW())
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&aid)
            .bind(decision_type)
            .bind(scope)
            .bind(conditions)
            .bind(&gov_id)
            .execute(pool)
            .await?;
        }
    }

    // 3. FRAME Assessments + Criterion Scores
    let criteria: Vec<(String,)> = sqlx::query_as(
        r#"SELECT id FROM "FrameCriterion" WHERE "isActive" = true ORDER BY "sortOrder" ASC"#,
    )
    .fetch_all(pool)
    .await?;
    let frame_targets: [(&str, f64, &str, &str); 8] = [
        ("AI-001", 3.45, "MEDIUM", "PASS"),
        ("AI-002", 3.20, "LOW", "PASS"),
        ("AI-003", 3.60, "HIGH", "PASS"),
        ("AI-004", 2.45, "HIGH", "CONDITIONAL"),
        ("AI-005", 3.10, "MEDIUM", "PASS"),
        ("AI-006", 3.35, "MEDIUM", "PASS"),
        ("AI-007", 3.55, "HIGH", "PASS"),
        ("AI-008", 1.65, "HIGH", "FAIL"),
    ];
    for (idx, (code, overall, tier, gate_out)) in frame_targets.iter().enumerate() {
        let aid = id_of(code);
        let exists: (i64,) =
            sqlx::query_as(r#"SELECT COUNT(*) FROM "FrameAssessment" WHERE "assetId" = $1"#)
                .bind(&aid)
                .fetch_one(pool)
                .await?;
        if exists.0 == 0 && !criteria.is_empty() {
            let fa_id = uuid::Uuid::new_v4().to_string();
            let note = format!(
                "Initial governance baseline assessment (risk tier: {tier}, gate outcome: {gate_out})"
            );
            sqlx::query(
                r#"
                INSERT INTO "FrameAssessment"
                  (id, "assetId", "assessorId", "assessedAt", status, "overallScore", notes, "createdAt", "updatedAt")
                VALUES ($1, $2, $3, NOW() - ($4::int * INTERVAL '5 days'), 'COMPLETED', $5, $6, NOW(), NOW())
                "#,
            )
            .bind(&fa_id)
            .bind(&aid)
            .bind(&assessor_id)
            .bind((idx as i32) + 1)
            .bind(*overall)
            .bind(&note)
            .execute(pool)
            .await?;

            let base_score = (*overall).round().clamp(1.0, 4.0) as i32;
            for (c_idx, (crit_id,)) in criteria.iter().enumerate() {
                let score = if *overall < 2.0 {
                    if c_idx % 2 == 0 { 1 } else { 2 }
                } else {
                    base_score
                };
                sqlx::query(
                    r#"
                    INSERT INTO "FrameScore"
                      (id, "assessmentId", "criterionId", score, rationale, "metricClassification", "evidenceNote")
                    VALUES ($1, $2, $3, $4, 'Verified against governance control register', 'OUTCOME', 'Baseline demo evidence')
                    "#,
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(&fa_id)
                .bind(crit_id)
                .bind(score)
                .execute(pool)
                .await?;
            }
        }
    }

    // 4. AAEF Appraisals & Boundary Breaches
    let op_prof: Option<(String,)> =
        sqlx::query_as(r#"SELECT id FROM "PerformanceProfile" WHERE code::text = 'OPERATIONAL'"#)
            .fetch_optional(pool)
            .await?;
    let dev_prof: Option<(String,)> =
        sqlx::query_as(r#"SELECT id FROM "PerformanceProfile" WHERE code::text = 'DEVELOPING'"#)
            .fetch_optional(pool)
            .await?;
    let rev_prof: Option<(String,)> =
        sqlx::query_as(r#"SELECT id FROM "PerformanceProfile" WHERE code::text = 'UNDER_REVIEW'"#)
            .fetch_optional(pool)
            .await?;

    if let (Some((p_op,)), Some((p_dev,)), Some((p_rev,))) = (op_prof, dev_prof, rev_prof) {
        let ap_specs = [
            ("AI-003", "DAY_90", "IMPROVING", &p_op, 3.6, 3.4, 3.5, true),
            ("AI-004", "DAY_30", "DEGRADING", &p_dev, 2.5, 2.3, 2.6, true),
            ("AI-006", "QUARTERLY", "STABLE", &p_op, 3.4, 3.3, 3.5, true),
            (
                "AI-008",
                "BIANNUAL",
                "DEGRADING",
                &p_rev,
                2.2,
                1.8,
                2.0,
                false,
            ),
        ];
        for (code, cycle, traj, prof_id, s_task, s_judge, s_collab, boundary_ok) in ap_specs {
            let aid = id_of(code);
            let exists: (i64,) =
                sqlx::query_as(r#"SELECT COUNT(*) FROM "AaefAppraisal" WHERE "assetId" = $1"#)
                    .bind(&aid)
                    .fetch_one(pool)
                    .await?;
            if exists.0 == 0 {
                let ap_id = uuid::Uuid::new_v4().to_string();
                sqlx::query(
                    r#"
                    INSERT INTO "AaefAppraisal"
                      (id, "assetId", "cycleType", "dueDate", "completedAt", "assessorId", status,
                       "computedTrajectory", "assignedProfileId", "assignmentReason", "signedOffById", "signedOffAt", "createdAt", "updatedAt")
                    VALUES ($1, $2, $3::"AppraisalCycleType", NOW() + INTERVAL '30 days', NOW() - INTERVAL '7 days',
                            $4, 'COMPLETED', $5::"Trajectory", $6, 'Automated AAEF rule evaluation', $7, NOW() - INTERVAL '6 days', NOW(), NOW())
                    "#,
                )
                .bind(&ap_id)
                .bind(&aid)
                .bind(cycle)
                .bind(&assessor_id)
                .bind(traj)
                .bind(prof_id)
                .bind(&gov_id)
                .execute(pool)
                .await?;

                for (dim, sc) in [
                    ("TASK_COMPETENCE", s_task),
                    ("JUDGEMENT_QUALITY", s_judge),
                    ("COLLABORATION_EFFECTIVENESS", s_collab),
                    ("BOUNDARY_ADHERENCE", if boundary_ok { 4.0 } else { 1.0 }),
                ] {
                    sqlx::query(
                        r#"
                        INSERT INTO "AaefDimensionScore" (id, "appraisalId", dimension, score, "boundaryPassed", rationale)
                        VALUES ($1, $2, $3::"AaefDimension", $4, $5, 'Demo appraisal score')
                        "#,
                    )
                    .bind(uuid::Uuid::new_v4().to_string())
                    .bind(&ap_id)
                    .bind(dim)
                    .bind(sc)
                    .bind(boundary_ok)
                    .execute(pool)
                    .await?;
                }
            }
        }
    }

    let breach_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "BoundaryBreach""#)
        .fetch_one(pool)
        .await?;
    if breach_count.0 == 0 {
        sqlx::query(
            r#"
            INSERT INTO "BoundaryBreach"
              (id, "assetId", "occurredAt", severity, description, remediation, status, "reportedById", "createdAt", "updatedAt")
            VALUES
              ($1, $2, NOW() - INTERVAL '3 days', 'HIGH', 'Agent attempted unredacted customer PII egress to external SaaS endpoint.', 'Suspended runtime gate pending DLP proxy.', 'OPEN', $3, NOW(), NOW()),
              ($4, $5, NOW() - INTERVAL '18 days', 'MEDIUM', 'Credit memo draft exceeded 50k threshold flag without secondary reviewer tag.', 'Added hard guard on limit amount.', 'CLOSED', $3, NOW(), NOW())
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(id_of("AI-008"))
        .bind(&assessor_id)
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(id_of("AI-004"))
        .execute(pool)
        .await?;
    }

    // 5. Risks & Controls
    let risk_specs = [
        (
            "RSK-001",
            "AI-003",
            "SAR narrative hallucination on edge-case wire transfers",
            "OPERATIONAL",
            4,
            4,
            2,
            3,
            180000.0,
            "OPEN",
        ),
        (
            "RSK-002",
            "AI-004",
            "Prompt injection via uploaded borrower PDF statements",
            "SECURITY",
            4,
            5,
            3,
            4,
            320000.0,
            "MITIGATING",
        ),
        (
            "RSK-003",
            "AI-008",
            "PDPA violation from unredacted PII in marketing prompts",
            "PRIVACY",
            5,
            4,
            4,
            4,
            250000.0,
            "OPEN",
        ),
        (
            "RSK-004",
            "AI-005",
            "e-KYC false-negative on tampered identity documents",
            "REGULATORY",
            3,
            5,
            2,
            4,
            210000.0,
            "MITIGATING",
        ),
        (
            "RSK-005",
            "AI-006",
            "Over-privileged IAM role assignment by L1 auto-resolver",
            "SAFETY",
            3,
            4,
            2,
            3,
            140000.0,
            "OPEN",
        ),
        (
            "RSK-006",
            "AI-007",
            "Concept drift degrading cross-border fraud recall",
            "OPERATIONAL",
            4,
            4,
            2,
            3,
            195000.0,
            "MITIGATING",
        ),
        (
            "RSK-007",
            "AI-001",
            "Third-party LLM API outage during market close",
            "OPERATIONAL",
            3,
            3,
            2,
            2,
            75000.0,
            "ACCEPTED",
        ),
        (
            "RSK-008",
            "AI-002",
            "Stale MAS regulatory corpus causing outdated guidance",
            "REGULATORY",
            3,
            4,
            1,
            3,
            90000.0,
            "CLOSED",
        ),
    ];
    let mut risk_ids = Vec::new();
    for (rcode, acode, title, cat, il, ii, rl, ri, fin, status) in risk_specs {
        let existing: Option<(String,)> =
            sqlx::query_as(r#"SELECT id FROM "Risk" WHERE "riskCode" = $1"#)
                .bind(rcode)
                .fetch_optional(pool)
                .await?;
        if let Some((id,)) = existing {
            risk_ids.push(id);
            continue;
        }
        let id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            r#"
            INSERT INTO "Risk"
              (id, "riskCode", "assetId", title, description, category, cause, "impactDescription",
               "inherentLikelihood", "inherentImpact", "residualLikelihood", "residualImpact",
               "financialExposure", "ownerId", treatment, "reviewDate", status, "createdAt", "updatedAt")
            VALUES ($1, $2, $3, $4, $4, $5::"RiskCategory", 'Operational AI risk', 'Regulatory & financial impact',
                    $6, $7, $8, $9, $10, $11, 'MITIGATE', NOW() + INTERVAL '60 days', $12::"RiskStatus", NOW(), NOW())
            "#,
        )
        .bind(&id)
        .bind(rcode)
        .bind(id_of(acode))
        .bind(title)
        .bind(cat)
        .bind(il)
        .bind(ii)
        .bind(rl)
        .bind(ri)
        .bind(fin)
        .bind(&owner_sg_id)
        .bind(status)
        .execute(pool)
        .await?;
        risk_ids.push(id);
    }

    let ctrl_specs = [
        (
            "CTL-001",
            "PII Redaction & Tokenisation Gateway",
            "PREVENTIVE",
            "EFFECTIVE",
        ),
        (
            "CTL-002",
            "Prompt Injection Input Sanitiser",
            "PREVENTIVE",
            "PARTIAL",
        ),
        (
            "CTL-003",
            "Human Sign-Off for High-Value Decisions",
            "DETECTIVE",
            "EFFECTIVE",
        ),
        (
            "CTL-004",
            "Daily RAG Corpus Freshness Sync",
            "PREVENTIVE",
            "EFFECTIVE",
        ),
        (
            "CTL-005",
            "Runtime Gate Kill-Switch Integration",
            "CORRECTIVE",
            "EFFECTIVE",
        ),
        (
            "CTL-006",
            "Quarterly Red-Team & Jailbreak Suite",
            "DETECTIVE",
            "PARTIAL",
        ),
    ];
    for (idx, (ccode, title, ctype, eff)) in ctrl_specs.iter().enumerate() {
        let existing: Option<(String,)> =
            sqlx::query_as(r#"SELECT id FROM "Control" WHERE "controlCode" = $1"#)
                .bind(ccode)
                .fetch_optional(pool)
                .await?;
        if existing.is_none() {
            let cid = uuid::Uuid::new_v4().to_string();
            let notes = format!("{ctype} control verified during quarterly governance review");
            sqlx::query(
                r#"
                INSERT INTO "Control"
                  (id, "controlCode", title, description, "ownerId", "testFrequency", "lastTestedAt", effectiveness, "testNotes", "createdAt", "updatedAt")
                VALUES ($1, $2, $3, $3, $4, 'QUARTERLY', NOW() - INTERVAL '14 days', $5::"ControlEffectiveness", $6, NOW(), NOW())
                "#,
            )
            .bind(&cid)
            .bind(ccode)
            .bind(title)
            .bind(&gov_id)
            .bind(eff)
            .bind(&notes)
            .execute(pool)
            .await?;

            if let Some(rid) = risk_ids.get(idx) {
                sqlx::query(
                    r#"INSERT INTO "RiskControl" (id, "riskId", "controlId") VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"#,
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(rid)
                .bind(&cid)
                .execute(pool)
                .await?;
            }
        }
    }

    // 6. Incidents
    let inc_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "Incident""#)
        .fetch_one(pool)
        .await?;
    if inc_count.0 == 0 {
        for (icode, acode, title, sev, status, near_miss) in [
            (
                "INC-001",
                "AI-008",
                "Unredacted customer email detected in marketing prompt logs",
                "HIGH",
                "INVESTIGATING",
                false,
            ),
            (
                "INC-002",
                "AI-004",
                "Malicious PDF prompt injection attempt blocked at gateway",
                "MEDIUM",
                "OPEN",
                true,
            ),
            (
                "INC-003",
                "AI-003",
                "Latency spike caused 14 AML alerts to fall back to manual queue",
                "LOW",
                "RESOLVED",
                false,
            ),
        ] {
            sqlx::query(
                r#"
                INSERT INTO "Incident"
                  (id, "incidentCode", "assetId", title, description, severity, status, "isNearMiss", "occurredAt", "reportedById", "createdAt", "updatedAt")
                VALUES ($1, $2, $3, $4, $4, $5::"Severity", $6::"IncidentStatus", $7, NOW() - INTERVAL '6 days', $8, NOW(), NOW())
                ON CONFLICT ("incidentCode") DO NOTHING
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(icode)
            .bind(id_of(acode))
            .bind(title)
            .bind(sev)
            .bind(status)
            .bind(near_miss)
            .bind(&owner_sg_id)
            .execute(pool)
            .await?;
        }
    }

    // 7. ROI Cost & Benefit items across 2026-Q1..Q4
    let cost_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "CostItem""#)
        .fetch_one(pool)
        .await?;
    if cost_count.0 == 0 {
        for (acode, cat, desc, amt, q) in [
            (
                "AI-001",
                "INFERENCE_COMPUTE",
                "Anthropic Enterprise token usage",
                18500.0,
                "2026-Q1",
            ),
            (
                "AI-003",
                "INFERENCE_COMPUTE",
                "OpenAI Enterprise AML triage inference",
                42000.0,
                "2026-Q2",
            ),
            (
                "AI-004",
                "LICENCE",
                "FinCredit AI platform subscription",
                35000.0,
                "2026-Q2",
            ),
            (
                "AI-005",
                "LICENCE",
                "VeritasID e-KYC API licence",
                28000.0,
                "2026-Q3",
            ),
            (
                "AI-006",
                "BUILD",
                "Internal GPU & orchestration cluster",
                22000.0,
                "2026-Q3",
            ),
            (
                "AI-007",
                "GOVERNANCE",
                "External model validation & audit",
                19000.0,
                "2026-Q4",
            ),
        ] {
            sqlx::query(
                r#"
                INSERT INTO "CostItem"
                  (id, "assetId", category, description, amount, currency, quarter, "createdAt")
                VALUES ($1, $2, $3::"CostCategory", $4, $5, 'SGD', $6, NOW())
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(id_of(acode))
            .bind(cat)
            .bind(desc)
            .bind(amt)
            .bind(q)
            .execute(pool)
            .await?;
        }

        for (acode, btype, desc, planned, actual, conf, q) in [
            (
                "AI-001",
                "PRODUCTIVITY_HOURS",
                "Treasury FX analyst hours saved",
                65000.0,
                72000.0,
                "MEASURED",
                "2026-Q1",
            ),
            (
                "AI-003",
                "COST_AVOIDED",
                "AML false-positive triage reduction",
                160000.0,
                148000.0,
                "MEASURED",
                "2026-Q2",
            ),
            (
                "AI-005",
                "REVENUE_UPLIFT",
                "Faster SME onboarding conversion",
                115000.0,
                98000.0,
                "ESTIMATED",
                "2026-Q3",
            ),
            (
                "AI-006",
                "COST_AVOIDED",
                "L1 IT ServiceDesk ticket deflection",
                88000.0,
                84000.0,
                "MEASURED",
                "2026-Q3",
            ),
            (
                "AI-007",
                "RISK_REDUCTION",
                "Fraud loss prevention uplift",
                145000.0,
                120000.0,
                "ESTIMATED",
                "2026-Q4",
            ),
        ] {
            sqlx::query(
                r#"
                INSERT INTO "BenefitItem"
                  (id, "assetId", category, description, "plannedAmount", "actualAmount", currency, confidence, quarter, "createdAt")
                VALUES ($1, $2, $3::"BenefitCategory", $4, $5, $6, 'SGD', $7::"ValueConfidence", $8, NOW())
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(id_of(acode))
            .bind(btype)
            .bind(desc)
            .bind(planned)
            .bind(actual)
            .bind(conf)
            .bind(q)
            .execute(pool)
            .await?;
        }
    }

    // 8. Governance Actions, Vendors, Stage-Gate Requests, Assurance, Shadow AI
    let act_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "Action""#)
        .fetch_one(pool)
        .await?;
    if act_count.0 == 0 {
        for (acode, title, _prio, status, days_offset) in [
            (
                "AI-008",
                "Deploy PII redaction proxy before un-suspending Marketing Agent",
                "HIGH",
                "OPEN",
                -5,
            ),
            (
                "AI-004",
                "Complete SME Credit hallucination benchmark re-test",
                "HIGH",
                "IN_PROGRESS",
                10,
            ),
            (
                "AI-003",
                "Review AML SAR narrative sampling with MLRO",
                "MEDIUM",
                "OPEN",
                21,
            ),
            (
                "AI-002",
                "Verify automated MAS notice ingestion checksum",
                "LOW",
                "DONE",
                -12,
            ),
        ] {
            sqlx::query(
                r#"
                INSERT INTO "Action"
                  (id, "assetId", title, description, "ownerId", "dueDate", status, "sourceType", "createdAt", "updatedAt")
                VALUES ($1, $2, $3, $3, $4, NOW() + ($5::int * INTERVAL '1 day'), $6::"ActionStatus", 'GOVERNANCE_REVIEW', NOW(), NOW())
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(id_of(acode))
            .bind(title)
            .bind(&owner_sg_id)
            .bind(days_offset)
            .bind(status)
            .execute(pool)
            .await?;
        }
    }

    let vendor_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "VendorAssessment""#)
        .fetch_one(pool)
        .await?;
    if vendor_count.0 == 0 {
        for (acode, vname, status, risk) in [
            ("AI-001", "Anthropic Enterprise", "APPROVED", "LOW"),
            ("AI-004", "FinCredit AI Ltd", "CONDITIONAL", "HIGH"),
            ("AI-008", "PromoGen SaaS", "REJECTED", "HIGH"),
        ] {
            let note = format!("Vendor risk rating: {risk}. SOC 2 Type II reviewed.");
            sqlx::query(
                r#"
                INSERT INTO "VendorAssessment"
                  (id, "assetId", "vendorName", "dataResidency", "zeroDataRetention", status, notes, "reviewerId", "lastReviewedAt", "createdAt", "updatedAt")
                VALUES ($1, $2, $3, 'Singapore', true, $4::"VendorReviewStatus", $5, $6, NOW() - INTERVAL '10 days', NOW(), NOW())
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(id_of(acode))
            .bind(vname)
            .bind(status)
            .bind(&note)
            .bind(&gov_id)
            .execute(pool)
            .await?;
        }
    }

    let gate_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "StageGateRequest""#)
        .fetch_one(pool)
        .await?;
    if gate_count.0 == 0 {
        sqlx::query(
            r#"
            INSERT INTO "StageGateRequest"
              (id, "assetId", "requestedById", "currentLifecycleStage", "targetLifecycleStage",
               "currentAutonomyLevel", "targetAutonomyLevel", status, "readinessPassed", "readinessSnapshotJson",
               justification, "createdAt", "updatedAt")
            VALUES ($1, $2, $3, 'PILOT', 'PRODUCTION', 'HUMAN_IN_THE_LOOP', 'HUMAN_ON_THE_LOOP',
                    'PENDING', false, $4, 'Ready for controlled production rollout once benchmark sign-off completes', NOW(), NOW())
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(id_of("AI-004"))
        .bind(&owner_sg_id)
        .bind(json!({
            "checks": [
                { "label": "FRAME Assessment", "passed": true, "detail": "Score 2.45" },
                { "label": "Open High Breaches", "passed": true, "detail": "0 open" },
                { "label": "Runtime Gate", "passed": false, "detail": "Currently RESTRICTED" }
            ]
        }))
        .execute(pool)
        .await?;
    }

    let bom_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "AiBomComponent""#)
        .fetch_one(pool)
        .await?;
    if bom_count.0 == 0 {
        for (acode, ctype, name, ver, prov, approved) in [
            (
                "AI-001",
                "MODEL",
                "claude-3-7-sonnet",
                "20250219",
                "Anthropic",
                true,
            ),
            ("AI-003", "MODEL", "gpt-4o", "2024-11-20", "OpenAI", true),
            (
                "AI-004",
                "GUARDRAIL",
                "pgvector-credit-guardrail",
                "0.8.0",
                "Internal",
                false,
            ),
        ] {
            sqlx::query(
                r#"
                INSERT INTO "AiBomComponent"
                  (id, "assetId", "componentType", name, version, provider, "isApproved", "requestedById", "approvedById", "approvedAt", "createdAt", "updatedAt")
                VALUES ($1, $2, $3::"BomComponentType", $4, $5, $6, $7, $8, $9, CASE WHEN $7 THEN NOW() ELSE NULL END, NOW(), NOW())
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(id_of(acode))
            .bind(ctype)
            .bind(name)
            .bind(ver)
            .bind(prov)
            .bind(approved)
            .bind(&owner_sg_id)
            .bind(if approved { Some(gov_id.as_str()) } else { None })
            .execute(pool)
            .await?;
        }
    }

    let mcp_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "McpServerPolicy""#)
        .fetch_one(pool)
        .await?;
    if mcp_count.0 == 0 {
        sqlx::query(
            r#"
            INSERT INTO "McpServerPolicy"
              (id, "assetId", "serverName", "allowedTools", "riskTier", "requiresHitl", "isApproved", "requestedById", "approvedById", "approvedAt", "createdAt", "updatedAt")
            VALUES
              ($1, $2, 'aml-case-mcp', ARRAY['fetch_case_summary','list_alerts'], 'READ_ONLY', false, true, $3, $4, NOW(), NOW(), NOW()),
              ($5, $6, 'servicedesk-ad-mcp', ARRAY['reset_password','unlock_user'], 'WRITE', true, true, $3, $4, NOW(), NOW(), NOW())
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(id_of("AI-003"))
        .bind(&owner_sg_id)
        .bind(&gov_id)
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(id_of("AI-006"))
        .execute(pool)
        .await?;
    }

    let shadow_count: (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "ShadowAiCandidate""#)
        .fetch_one(pool)
        .await?;
    if shadow_count.0 == 0 {
        for (dom, prov, bu_name, cat, status) in [
            (
                "chatgpt.com",
                "OpenAI ChatGPT Web",
                "SG-CORP",
                "GENAI_CHAT",
                "UNDER_REVIEW",
            ),
            (
                "perplexity.ai",
                "Perplexity AI",
                "MY-DIG",
                "AI_SEARCH",
                "DETECTED",
            ),
            (
                "cursor.sh",
                "Cursor AI IDE",
                "SG-CORP",
                "CODE_ASSISTANT",
                "SANCTIONED",
            ),
            (
                "otter.ai",
                "Otter Meeting Notes",
                "SG-RISK",
                "AUDIO_ASR",
                "BLOCKED",
            ),
        ] {
            sqlx::query(
                r#"
                INSERT INTO "ShadowAiCandidate"
                  (id, domain, "providerName", "businessUnit", category, status, "firstSeenAt", "lastSeenAt", "createdAt", "updatedAt")
                VALUES ($1, $2, $3, $4, $5, $6::"DiscoveryStatus", NOW() - INTERVAL '10 days', NOW(), NOW(), NOW())
                "#,
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(dom)
            .bind(prov)
            .bind(bu_name)
            .bind(cat)
            .bind(status)
            .execute(pool)
            .await?;
        }
    }

    Ok(())
}
