mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_m1_security_headers_no_cdn_and_csrf_origin() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    // 1. Response to /login includes CSP, Permissions-Policy, COOP, and no CDN tags.
    let res_login = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_login.status(), StatusCode::OK);
    let csp = res_login
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        csp.contains("default-src 'self'") && csp.contains("script-src 'self'"),
        "Missing or weak CSP header: {csp}"
    );
    assert!(
        !csp.contains("'unsafe-inline'"),
        "CSP must not allow unsafe-inline: {csp}"
    );
    assert_eq!(
        res_login
            .headers()
            .get("cross-origin-opener-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    assert!(
        res_login.headers().contains_key("permissions-policy"),
        "Missing Permissions-Policy header"
    );

    let html = String::from_utf8(
        axum::body::to_bytes(res_login.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!html.contains("cdn.tailwindcss.com"));
    assert!(!html.contains("unpkg.com/htmx.org"));
    assert!(html.contains("/static/css/app.css"));

    // 2. /api/* responses carry Cache-Control: no-store.
    let res_health = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res_health
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // 3. POST /api/risks with session cookie and evil Origin returns 403.
    let suffix = uuid::Uuid::new_v4().to_string();
    let (_uid, cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("m1-user-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Admin,
        None,
    )
    .await;

    let res_evil = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/risks")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, "https://evil.example")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "title": "CSRF test" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_evil.status(), StatusCode::FORBIDDEN);

    let res_missing = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/risks")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "title": "CSRF test" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_missing.status(), StatusCode::FORBIDDEN);
}
