mod common;

use aegis_rust::security::url_guard::{validate_safe_http_url, validate_safe_outbound_url};
use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[test]
fn test_m4_reserved_ipv4_and_ipv6_ranges_blocked() {
    let blocked = [
        "http://127.0.0.1:8080/v1",
        "http://10.0.0.5/v1",
        "http://172.16.0.1/v1",
        "http://192.168.1.1/v1",
        "http://169.254.169.254/latest/meta-data",
        "http://100.64.0.1/v1",
        "http://192.0.0.1/v1",
        "http://198.18.0.1/v1",
        "http://192.0.2.1/v1",
        "http://198.51.100.1/v1",
        "http://203.0.113.1/v1",
        "http://[::1]:8080/v1",
        "http://[fe80::1]/v1",
        "http://[fc00::1]/v1",
        "http://[64:ff9b::7f00:1]/v1",
        "http://[2002:7f00:1::1]/v1",
        "http://[::7f00:1]/v1",
        "http://[::ffff:127.0.0.1]/v1",
    ];
    for url in blocked {
        assert!(
            validate_safe_http_url(url, false).is_err(),
            "Expected {url} to be blocked"
        );
    }
}

#[tokio::test]
async fn test_m4_dns_failure_and_localhost_rejected() {
    assert!(
        validate_safe_outbound_url("http://localhost:11434/v1", false)
            .await
            .is_err()
    );
    assert!(
        validate_safe_outbound_url("https://nonexistent.invalid.example.test/v1", false)
            .await
            .is_err(),
        "DNS resolution failure must fail validation"
    );
}

#[tokio::test]
async fn test_m4_patch_ai_config_validates_base_url_at_save_time() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let (_uid, admin_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("m4-admin-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Admin,
        None,
    )
    .await;

    let res = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/ai/config")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "provider": "CUSTOM_OPENAI",
                        "baseUrl": "http://127.0.0.1:11434/v1",
                        "model": "llama3",
                        "apiKey": "test-key",
                        "currentPassword": "StrongPass123!@#"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}
