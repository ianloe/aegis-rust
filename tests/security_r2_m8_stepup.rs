mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_r2_m8_privileged_actions_require_step_up_auth() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let (_admin_id, admin_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("admin-m8-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Admin,
        None,
    )
    .await;

    // 1. Creating an ADMIN user without step-up -> 401; with step-up -> 201.
    let res_create_no_pw = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/users")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "email": format!("new-admin-{suffix}@example.com"),
                        "name": "New Admin",
                        "password": "VeryUniquePass!9988",
                        "roleCode": "ADMIN",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_create_no_pw.status(), StatusCode::UNAUTHORIZED);

    let res_create_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/users")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "email": format!("new-admin-{suffix}@example.com"),
                        "name": "New Admin",
                        "password": "VeryUniquePass!9988",
                        "roleCode": "ADMIN",
                        "currentPassword": "StrongPass123!@#",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_create_ok.status(), StatusCode::CREATED);

    // 2. Promoting an existing AUDITOR to GOVERNANCE_OFFICE without step-up -> 401.
    let (auditor_id, _) = common::create_test_user(
        &pool,
        &cfg,
        &format!("aud-m8-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Auditor,
        None,
    )
    .await;
    let res_promo_no_pw = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/users")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "id": auditor_id,
                        "roleCode": "GOVERNANCE_OFFICE",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_promo_no_pw.status(), StatusCode::UNAUTHORIZED);

    // 3. patch_ai_config without step-up -> 401.
    let res_ai_no_pw = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/ai/config")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "provider": "OPENAI",
                        "model": "gpt-4o-mini",
                        "apiKey": "sk-test-123456789",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_ai_no_pw.status(), StatusCode::UNAUTHORIZED);

    // 4. Changing webhookUrl / telegramChatId on an alert rule without step-up -> 401.
    let rule_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "AlertRule" (id, "eventType", label, description, "isEnabled", channel, "updatedAt")
        VALUES ($1, $2, 'Test Alert', 'Test alert description', true, 'WEBHOOK', NOW())
        "#,
    )
    .bind(&rule_id)
    .bind(format!("TEST_EVT_{}", &suffix[..8]))
    .execute(&pool)
    .await
    .unwrap();

    let res_alert_no_pw = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/alerts")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "id": rule_id,
                        "webhookUrl": "https://hooks.example.com/aegis",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_alert_no_pw.status(), StatusCode::UNAUTHORIZED);

    // 5. Creating a telemetry key with allowAllAssets or discovery:ingest without step-up -> 401; with step-up -> 201.
    let res_key_no_pw = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/telemetry/keys")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "Discovery Key",
                        "allowedAssetCodes": ["*"],
                        "allowAllAssets": true,
                        "scopes": ["discovery:ingest"],
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_key_no_pw.status(), StatusCode::UNAUTHORIZED);

    let (_admin2_id, admin2_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("admin2-m8-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Admin,
        None,
    )
    .await;

    let res_key_ok = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/telemetry/keys")
                .header(header::COOKIE, &admin2_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "Discovery Key",
                        "allowedAssetCodes": ["*"],
                        "allowAllAssets": true,
                        "scopes": ["discovery:ingest"],
                        "currentPassword": "StrongPass123!@#",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_key_ok.status(), StatusCode::CREATED);
}
