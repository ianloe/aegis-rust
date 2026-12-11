pub mod aaef;
pub mod admin_and_ai;
pub mod assets;
pub mod assurance;
pub mod auth;
pub mod compliance;
pub mod discovery;
pub mod frame;
pub mod health;
pub mod pages;
pub mod risks;
pub mod roi_and_pdf;
pub mod telemetry;

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::json;
use tower_http::{services::ServeDir, set_header::SetResponseHeaderLayer, trace::TraceLayer};
use url::Url;

use crate::auth::session::{
    HOST_SESSION_COOKIE_NAME, SESSION_COOKIE_NAME, resolve_session_from_token,
};
use crate::state::AppState;

fn origin_matches(candidate: &str, expected: &str, allow_local_loopback_alias: bool) -> bool {
    let Ok(cand_url) = Url::parse(candidate) else {
        return false;
    };
    let Ok(exp_url) = Url::parse(expected) else {
        return false;
    };
    if cand_url.scheme() != exp_url.scheme()
        || cand_url.port_or_known_default() != exp_url.port_or_known_default()
    {
        return false;
    }
    let ch = cand_url.host_str();
    let eh = exp_url.host_str();
    if ch == eh {
        return true;
    }
    allow_local_loopback_alias
        && matches!(
            (ch, eh),
            (Some("localhost"), Some("127.0.0.1")) | (Some("127.0.0.1"), Some("localhost"))
        )
}

async fn security_and_csrf_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    let has_bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("Bearer "));

    let session_cookie_val = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let mut host_val = None;
            let mut std_val = None;
            for part in v.split(';') {
                let trimmed = part.trim();
                if let Some((name, val)) = trimmed.split_once('=') {
                    if name == HOST_SESSION_COOKIE_NAME {
                        host_val = Some(val.to_string());
                    } else if name == SESSION_COOKIE_NAME {
                        std_val = Some(val.to_string());
                    }
                }
            }
            host_val.or(std_val)
        });

    if method != Method::GET
        && method != Method::HEAD
        && !has_bearer
        && session_cookie_val.is_some()
    {
        let candidate = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .or_else(|| {
                req.headers()
                    .get(header::REFERER)
                    .and_then(|v| v.to_str().ok())
            });
        let allow_alias = state.config.allow_insecure_http;
        let ok =
            candidate.is_some_and(|c| origin_matches(c, &state.config.app_origin, allow_alias));
        if !ok {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "CSRF origin check failed." })),
            )
                .into_response();
        }
    }

    if path.starts_with("/api/")
        && !has_bearer
        && !matches!(
            path.as_str(),
            "/api/auth/me"
                | "/api/auth/security"
                | "/api/auth/logout"
                | "/api/auth/login"
                | "/api/health"
        )
        && let Some(ref token) = session_cookie_val
        && let Some(sess) =
            resolve_session_from_token(&state.pool, &state.config, Some(token.as_str())).await
        && sess.must_change_password
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Password change required before accessing this endpoint." })),
        )
            .into_response();
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    if path.starts_with("/api/") && !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    } else if path.starts_with("/static/js/") || path.starts_with("/static/css/") {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, must-revalidate"),
        );
    }
    if state.config.is_production && !state.config.allow_insecure_http {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        // Health
        .route("/api/health", get(health::health_check))
        // Auth & Security
        .route("/api/auth/login", post(auth::login))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/auth/me", get(auth::me))
        .route(
            "/api/auth/sessions",
            get(auth::list_sessions).delete(auth::revoke_sessions),
        )
        .route(
            "/api/auth/security",
            get(auth::get_security).post(auth::post_security),
        )
        .route("/api/auth/sso", get(auth::sso_initiate))
        .route("/api/auth/sso/callback", get(auth::sso_callback))
        .route("/api/auth/passkey/options", post(auth::passkey_options))
        .route("/api/auth/passkey/verify", post(auth::passkey_verify))
        .route(
            "/api/auth/passkey",
            axum::routing::delete(auth::delete_passkey),
        )
        .route(
            "/api/auth/passkey/login/options",
            post(auth::passkey_login_options),
        )
        .route(
            "/api/auth/passkey/login/verify",
            post(auth::passkey_login_verify),
        )
        // Assets
        .route(
            "/api/assets",
            get(assets::list_assets).post(assets::create_asset),
        )
        .route("/api/assets/export", get(assets::export_assets_csv))
        .route("/api/assets/import", post(assets::import_assets_csv))
        .route(
            "/api/assets/{id}",
            get(assets::get_asset)
                .patch(assets::update_asset)
                .delete(assets::delete_asset),
        )
        .route(
            "/api/assets/{id}/gate",
            get(assets::get_asset_gate).patch(assets::patch_asset_gate),
        )
        // FRAME
        .route(
            "/api/frame/assessments",
            get(frame::list_frame_assessments).post(frame::create_frame_assessment),
        )
        .route(
            "/api/frame/authority",
            get(frame::list_authority_rules).post(frame::create_authority_rule),
        )
        // AAEF
        .route(
            "/api/aaef/appraisals",
            get(aaef::list_appraisals)
                .post(aaef::create_appraisal)
                .patch(aaef::patch_appraisal),
        )
        .route(
            "/api/aaef/breaches",
            get(aaef::list_breaches)
                .post(aaef::create_breach)
                .patch(aaef::close_breach),
        )
        // Risks, Controls, Incidents, Actions
        .route(
            "/api/risks",
            get(risks::list_risks)
                .post(risks::create_risk)
                .patch(risks::update_risk),
        )
        .route("/api/risks/export", get(risks::export_risks_csv))
        .route("/api/risks/import", post(risks::import_risks_csv))
        .route(
            "/api/controls",
            get(risks::list_controls)
                .post(risks::create_control)
                .patch(risks::patch_control),
        )
        .route(
            "/api/incidents",
            get(risks::list_incidents)
                .post(risks::create_incident)
                .patch(risks::patch_incident),
        )
        .route(
            "/api/actions",
            get(risks::list_actions)
                .post(risks::create_action)
                .patch(risks::patch_action),
        )
        // Compliance, Gates, Vendors, Evidence
        .route(
            "/api/compliance",
            get(compliance::list_compliance)
                .post(compliance::create_mapping)
                .delete(compliance::delete_mapping),
        )
        .route(
            "/api/gates",
            get(compliance::list_gates)
                .post(compliance::create_gate)
                .patch(compliance::patch_gate),
        )
        .route(
            "/api/vendors",
            get(compliance::list_vendors).post(compliance::upsert_vendor),
        )
        .route(
            "/api/evidence",
            get(compliance::list_evidence)
                .post(compliance::upload_evidence)
                .delete(compliance::delete_evidence)
                .layer(DefaultBodyLimit::max(25 * 1024 * 1024)),
        )
        .route(
            "/api/evidence/{id}/download",
            get(compliance::download_evidence),
        )
        // ROI & Board Pack PDF
        .route(
            "/api/roi",
            get(roi_and_pdf::get_roi)
                .post(roi_and_pdf::create_roi_item)
                .delete(roi_and_pdf::delete_roi_item),
        )
        .route(
            "/api/board-pack/pdf",
            get(roi_and_pdf::export_board_pack_pdf),
        )
        // Telemetry
        .route(
            "/api/telemetry/keys",
            get(telemetry::list_telemetry_keys)
                .post(telemetry::create_telemetry_key)
                .patch(telemetry::patch_telemetry_key)
                .delete(telemetry::delete_telemetry_key),
        )
        .route("/api/telemetry/ingest", post(telemetry::ingest_telemetry))
        .route("/api/telemetry/pydantic", post(telemetry::ingest_pydantic))
        .route("/api/telemetry/mcp-a2a", post(telemetry::ingest_mcp_a2a))
        // Discovery
        .route(
            "/api/discovery",
            get(discovery::list_discoveries).patch(discovery::patch_discovery),
        )
        .route("/api/discovery/ingest", post(discovery::ingest_discovery))
        // Assurance
        .route(
            "/api/assurance",
            get(assurance::get_assurance)
                .post(assurance::post_assurance)
                .patch(assurance::patch_assurance)
                .delete(assurance::delete_assurance),
        )
        // Admin, Alerts, Audit, AI
        .route(
            "/api/admin/config",
            get(admin_and_ai::get_admin_config).patch(admin_and_ai::patch_admin_config),
        )
        .route(
            "/api/admin/users",
            get(admin_and_ai::list_users)
                .post(admin_and_ai::create_user)
                .patch(admin_and_ai::patch_user),
        )
        .route(
            "/api/admin/business-units",
            get(admin_and_ai::list_business_units)
                .post(admin_and_ai::create_business_unit)
                .patch(admin_and_ai::patch_business_unit)
                .delete(admin_and_ai::delete_business_unit),
        )
        .route(
            "/api/admin/asset-types",
            get(admin_and_ai::list_asset_types)
                .post(admin_and_ai::create_asset_type)
                .patch(admin_and_ai::patch_asset_type)
                .delete(admin_and_ai::delete_asset_type),
        )
        .route(
            "/api/alerts",
            get(admin_and_ai::list_alerts)
                .patch(admin_and_ai::patch_alert_rule)
                .post(admin_and_ai::run_alerts_digest),
        )
        .route("/api/audit", get(admin_and_ai::list_audit_logs))
        .route(
            "/api/ai/config",
            get(admin_and_ai::get_ai_config).patch(admin_and_ai::patch_ai_config),
        )
        .route("/api/ai/insights", post(admin_and_ai::post_ai_insights))
        // SSR HTML Pages
        .route("/login", get(pages::login_page))
        .route("/", get(pages::dashboard_page))
        .route("/assets", get(pages::assets_page))
        .route("/assets/{id}", get(pages::asset_detail_page))
        .route("/frame", get(pages::frame_page))
        .route("/aaef", get(pages::aaef_page))
        .route("/risks", get(pages::risks_page))
        .route("/compliance", get(pages::compliance_page))
        .route("/roi", get(pages::roi_page))
        .route("/assurance", get(pages::assurance_page))
        .route("/shadow-ai", get(pages::shadow_ai_page))
        .route("/queue", get(pages::queue_page))
        .route("/vendors", get(pages::vendors_page))
        .route("/evidence", get(pages::evidence_page))
        .route("/integrations", get(pages::integrations_page))
        .route("/audit", get(pages::audit_page))
        .route("/admin", get(pages::admin_page))
        .route("/security", get(pages::security_page))
        .route("/manual", get(pages::manual_page))
        .route("/learn", get(pages::learn_page))
        .route("/about", get(pages::about_page))
        // Static files
        .nest_service("/static", ServeDir::new("static"))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_and_csrf_middleware,
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
            ),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::REFERRER_POLICY,
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
