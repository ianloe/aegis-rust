use askama::Template;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect, Response},
};
use axum_extra::extract::CookieJar;

use crate::{
    auth::session::{SessionUser, resolve_session_from_token},
    governance::roi_engine::{
        BenefitEntryInput, CostEntryInput, FinancialConfig, LinkedRiskExposureInput,
        calculate_generic_roi,
    },
    models::{Currency, RoleCode, ValueConfidence},
    state::AppState,
};

fn render_html<T: Template>(tmpl: T) -> Response {
    match tmpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "Template render failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "Template render error").into_response()
        }
    }
}

async fn require_page_user(state: &AppState, jar: &CookieJar) -> Result<SessionUser, Response> {
    let token = crate::auth::session::extract_session_token(jar);
    resolve_session_from_token(&state.pool, &state.config, token)
        .await
        .ok_or_else(|| Redirect::to("/login").into_response())
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate;

pub async fn login_page() -> Response {
    render_html(LoginTemplate)
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    active_nav: &'static str,
    user_name: String,
    user_role: String,
    total_assets: i64,
    agent_assets: i64,
    avg_frame: String,
    risk_adjusted_roi: f64,
    headline_roi: f64,
    appetite_breaches: i64,
    overdue_actions: i64,
}

pub async fn dashboard_page(State(state): State<AppState>, jar: CookieJar) -> Response {
    let user = match require_page_user(&state, &jar).await {
        Ok(u) => u,
        Err(redir) => return redir,
    };

    let is_owner = user.role == RoleCode::AssetOwner;

    let total_assets: (i64,) = if is_owner {
        sqlx::query_as(
            r#"SELECT COUNT(*) FROM "AIAsset" a WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))"#,
        )
        .bind(&user.id)
        .bind(&user.business_unit_id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or((0,))
    } else {
        sqlx::query_as(r#"SELECT COUNT(*) FROM "AIAsset""#)
            .fetch_one(&state.pool)
            .await
            .unwrap_or((0,))
    };
    let agent_assets: (i64,) = if is_owner {
        sqlx::query_as(
            r#"SELECT COUNT(*) FROM "AIAsset" a WHERE a."isAgent" = true AND (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))"#,
        )
        .bind(&user.id)
        .bind(&user.business_unit_id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or((0,))
    } else {
        sqlx::query_as(r#"SELECT COUNT(*) FROM "AIAsset" WHERE "isAgent" = true"#)
            .fetch_one(&state.pool)
            .await
            .unwrap_or((0,))
    };
    let avg_frame: (Option<f64>,) = if is_owner {
        sqlx::query_as(
            r#"SELECT AVG(f."overallScore") FROM "FrameAssessment" f JOIN "AIAsset" a ON a.id = f."assetId" WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))"#,
        )
        .bind(&user.id)
        .bind(&user.business_unit_id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or((None,))
    } else {
        sqlx::query_as(r#"SELECT AVG("overallScore") FROM "FrameAssessment""#)
            .fetch_one(&state.pool)
            .await
            .unwrap_or((None,))
    };
    let appetite_breaches: (i64,) = if is_owner {
        sqlx::query_as(
            r#"SELECT COUNT(*) FROM "Risk" r JOIN "AIAsset" a ON a.id = r."assetId" WHERE r.status::text <> 'CLOSED' AND (r."residualLikelihood" * r."residualImpact") > 12 AND (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))"#,
        )
        .bind(&user.id)
        .bind(&user.business_unit_id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or((0,))
    } else {
        sqlx::query_as(
            r#"SELECT COUNT(*) FROM "Risk" WHERE status::text <> 'CLOSED' AND ("residualLikelihood" * "residualImpact") > 12"#,
        )
        .fetch_one(&state.pool)
        .await
        .unwrap_or((0,))
    };
    let overdue_actions: (i64,) = if is_owner {
        sqlx::query_as(
            r#"SELECT COUNT(*) FROM "Action" act JOIN "AIAsset" a ON a.id = act."assetId" WHERE act.status::text <> 'DONE' AND act."dueDate" < NOW() AND (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))"#,
        )
        .bind(&user.id)
        .bind(&user.business_unit_id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or((0,))
    } else {
        sqlx::query_as(
            r#"SELECT COUNT(*) FROM "Action" WHERE status::text <> 'DONE' AND "dueDate" < NOW()"#,
        )
        .fetch_one(&state.pool)
        .await
        .unwrap_or((0,))
    };

    let cost_rows: Vec<(f64, String, String)> = if is_owner {
        sqlx::query_as(
            r#"SELECT c.amount, c.currency::text, c.quarter FROM "CostItem" c JOIN "AIAsset" a ON a.id = c."assetId" WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))"#,
        )
        .bind(&user.id)
        .bind(&user.business_unit_id)
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
    } else {
        sqlx::query_as(r#"SELECT amount, currency::text, quarter FROM "CostItem""#)
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default()
    };
    let benefit_rows: Vec<(f64, f64, String, String, String)> = if is_owner {
        sqlx::query_as(
            r#"SELECT b."plannedAmount", b."actualAmount", b.currency::text, b.quarter, b.confidence::text FROM "BenefitItem" b JOIN "AIAsset" a ON a.id = b."assetId" WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))"#,
        )
        .bind(&user.id)
        .bind(&user.business_unit_id)
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
    } else {
        sqlx::query_as(
            r#"SELECT "plannedAmount", "actualAmount", currency::text, quarter, confidence::text FROM "BenefitItem""#,
        )
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
    };
    let risk_rows: Vec<(i32, i32, Option<f64>, String)> = if is_owner {
        sqlx::query_as(
            r#"SELECT r."residualLikelihood", r."residualImpact", r."financialExposure", r.status::text FROM "Risk" r JOIN "AIAsset" a ON a.id = r."assetId" WHERE (a."ownerId" = $1 OR a."overseerId" = $1 OR ($2::text IS NOT NULL AND a."businessUnitId" = $2))"#,
        )
        .bind(&user.id)
        .bind(&user.business_unit_id)
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
    } else {
        sqlx::query_as(
            r#"SELECT "residualLikelihood", "residualImpact", "financialExposure", status::text FROM "Risk""#,
        )
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
    };

    let roi = calculate_generic_roi(
        &cost_rows
            .into_iter()
            .map(|r| CostEntryInput {
                amount: r.0,
                currency: Currency::from_str_opt(&r.1).unwrap_or(Currency::Sgd),
                quarter: r.2,
            })
            .collect::<Vec<_>>(),
        &benefit_rows
            .into_iter()
            .map(|r| BenefitEntryInput {
                planned_amount: r.0,
                actual_amount: r.1,
                currency: Currency::from_str_opt(&r.2).unwrap_or(Currency::Sgd),
                quarter: r.3,
                confidence: ValueConfidence::from_str_opt(&r.4)
                    .unwrap_or(ValueConfidence::Estimated),
            })
            .collect::<Vec<_>>(),
        &risk_rows
            .into_iter()
            .map(|r| LinkedRiskExposureInput {
                residual_likelihood: r.0,
                residual_impact: r.1,
                financial_exposure: r.2,
                status: Some(r.3),
            })
            .collect::<Vec<_>>(),
        Currency::Sgd,
        FinancialConfig::default(),
    );

    render_html(DashboardTemplate {
        active_nav: "dashboard",
        user_name: user.name,
        user_role: user.role.as_str().to_string(),
        total_assets: total_assets.0,
        agent_assets: agent_assets.0,
        avg_frame: format!("{:.2}", avg_frame.0.unwrap_or(0.0)),
        risk_adjusted_roi: roi.risk_adjusted_roi_percent,
        headline_roi: roi.roi_percent,
        appetite_breaches: appetite_breaches.0,
        overdue_actions: overdue_actions.0,
    })
}

struct AssetRowView {
    id: String,
    asset_code: String,
    name: String,
    asset_type: String,
    lifecycle_stage: String,
    autonomy_level: String,
}

#[derive(Template)]
#[template(path = "assets.html")]
struct AssetsTemplate {
    active_nav: &'static str,
    user_name: String,
    user_role: String,
    assets: Vec<AssetRowView>,
}

pub async fn assets_page(State(state): State<AppState>, jar: CookieJar) -> Response {
    let user = match require_page_user(&state, &jar).await {
        Ok(u) => u,
        Err(redir) => return redir,
    };

    let rows: Vec<(String, String, String, String, String, String)> = sqlx::query_as(
        r#"
        SELECT id, "assetCode", name, "assetType"::text, "lifecycleStage"::text,
               "autonomyLevel"::text
        FROM "AIAsset"
        ORDER BY "assetCode" ASC
        "#,
    )
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();

    let assets = rows
        .into_iter()
        .map(|r| AssetRowView {
            id: r.0,
            asset_code: r.1,
            name: r.2,
            asset_type: r.3,
            lifecycle_stage: r.4,
            autonomy_level: r.5,
        })
        .collect();

    render_html(AssetsTemplate {
        active_nav: "assets",
        user_name: user.name,
        user_role: user.role.as_str().to_string(),
        assets,
    })
}

#[derive(Template)]
#[template(path = "asset_detail.html")]
struct AssetDetailTemplate {
    active_nav: &'static str,
    user_name: String,
    user_role: String,
    asset_id: String,
    asset_code: String,
    name: String,
    description: String,
    asset_type: String,
    lifecycle_stage: String,
    autonomy_level: String,
    runtime_gate_status: String,
}

pub async fn asset_detail_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<String>,
) -> Response {
    let user = match require_page_user(&state, &jar).await {
        Ok(u) => u,
        Err(redir) => return redir,
    };

    let row: Option<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )> = sqlx::query_as(
        r#"
            SELECT id, "assetCode", name, description, "assetType"::text,
                   "lifecycleStage"::text, "autonomyLevel"::text, "runtimeGateStatus"::text
            FROM "AIAsset" WHERE id = $1 OR "assetCode" = $1
            "#,
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);

    let Some(r) = row else {
        return Redirect::to("/assets").into_response();
    };

    render_html(AssetDetailTemplate {
        active_nav: "assets",
        user_name: user.name,
        user_role: user.role.as_str().to_string(),
        asset_id: r.0,
        asset_code: r.1,
        name: r.2,
        description: r.3,
        asset_type: r.4,
        lifecycle_stage: r.5,
        autonomy_level: r.6,
        runtime_gate_status: r.7,
    })
}

macro_rules! page_template {
    ($struct_name:ident, $path:literal, $fn_name:ident, $nav:literal) => {
        #[derive(Template)]
        #[template(path = $path)]
        struct $struct_name {
            active_nav: &'static str,
            user_name: String,
            user_role: String,
        }

        pub async fn $fn_name(State(s): State<AppState>, jar: CookieJar) -> Response {
            let user = match require_page_user(&s, &jar).await {
                Ok(u) => u,
                Err(redir) => return redir,
            };
            render_html($struct_name {
                active_nav: $nav,
                user_name: user.name,
                user_role: user.role.as_str().to_string(),
            })
        }
    };
}

page_template!(FrameTemplate, "frame.html", frame_page, "frame");
page_template!(AaefTemplate, "aaef.html", aaef_page, "aaef");
page_template!(RisksTemplate, "risks.html", risks_page, "risks");
page_template!(
    ComplianceTemplate,
    "compliance.html",
    compliance_page,
    "compliance"
);
page_template!(RoiTemplate, "roi.html", roi_page, "roi");
page_template!(
    AssuranceTemplate,
    "assurance.html",
    assurance_page,
    "assurance"
);
page_template!(
    ShadowAiTemplate,
    "shadow_ai.html",
    shadow_ai_page,
    "shadow-ai"
);
page_template!(QueueTemplate, "queue.html", queue_page, "queue");
page_template!(VendorsTemplate, "vendors.html", vendors_page, "vendors");
page_template!(EvidenceTemplate, "evidence.html", evidence_page, "evidence");
page_template!(
    IntegrationsTemplate,
    "integrations.html",
    integrations_page,
    "integrations"
);
page_template!(AuditTemplate, "audit.html", audit_page, "audit");
page_template!(AdminTemplate, "admin.html", admin_page, "admin");
page_template!(SecurityTemplate, "security.html", security_page, "security");

page_template!(ManualTemplate, "manual.html", manual_page, "manual");
page_template!(AboutTemplate, "about.html", about_page, "about");

#[derive(Template)]
#[template(path = "learn.html")]
struct LearnTemplate {
    active_nav: &'static str,
    user_name: String,
    user_role: String,
    is_trainer_eligible: bool,
}

pub async fn learn_page(State(s): State<AppState>, jar: CookieJar) -> Response {
    let user = match require_page_user(&s, &jar).await {
        Ok(u) => u,
        Err(redir) => return redir,
    };
    let is_trainer_eligible = matches!(
        user.role.as_str(),
        "ADMIN" | "GOVERNANCE_OFFICE" | "ASSESSOR"
    );
    render_html(LearnTemplate {
        active_nav: "learn",
        user_name: user.name,
        user_role: user.role.as_str().to_string(),
        is_trainer_eligible,
    })
}
