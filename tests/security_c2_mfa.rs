mod common;

use aegis_rust::{
    auth::mfa::generate_totp_code, models::RoleCode, security::secret_crypto::decrypt_secret,
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use chrono::Utc;
use serde_json::{Value, json};
use tower::ServiceExt;

#[tokio::test]
async fn test_c2_mfa_reset_and_disable_requires_password_and_totp_and_audits() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        eprintln!("Skipping DB integration test (no reachable PostgreSQL)");
        return;
    };

    let email = format!("c2-{}@example.org", uuid::Uuid::new_v4());
    let pw = "StrongTestPassword123!";
    let (user_id, mut cookie) =
        common::create_test_user(&pool, &cfg, &email, pw, RoleCode::AssetOwner, None).await;

    // 1. setup_mfa without currentPassword must be rejected (401)
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/security")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .header(axum::http::header::ORIGIN, &cfg.app_origin)
                .body(Body::from(json!({ "action": "setup_mfa" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 2. setup_mfa with currentPassword succeeds and writes MFA_SETUP_STARTED audit
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/security")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .header(axum::http::header::ORIGIN, &cfg.app_origin)
                .body(Body::from(
                    json!({ "action": "setup_mfa", "currentPassword": pw }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body_bytes = http_body_util::BodyExt::collect(res.into_body())
        .await
        .unwrap()
        .to_bytes();
    let setup_json: Value = serde_json::from_slice(&body_bytes).unwrap();
    let secret = setup_json["secret"].as_str().unwrap().to_string();
    assert!(
        setup_json["qrDataUrl"]
            .as_str()
            .unwrap_or("")
            .starts_with("data:image/svg+xml;base64,")
    );

    // 3. verify_mfa enables MFA and writes MFA_ENABLED audit
    let code = generate_totp_code(&secret, Utc::now().timestamp_millis(), 30);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/security")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .header(axum::http::header::ORIGIN, &cfg.app_origin)
                .body(Body::from(
                    json!({ "action": "verify_mfa", "code": code }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 4. setup_mfa when MFA is ALREADY enabled must return 409 and leave mfaEnabled = true
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/security")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .header(axum::http::header::ORIGIN, &cfg.app_origin)
                .body(Body::from(
                    json!({ "action": "setup_mfa", "currentPassword": pw }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let mfa_row: (bool, Option<String>) =
        sqlx::query_as(r#"SELECT "mfaEnabled", "mfaSecret" FROM "User" WHERE id = $1"#)
            .bind(&user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(mfa_row.0, "mfaEnabled must remain true");
    assert_eq!(decrypt_secret(&cfg, mfa_row.1.as_deref()), secret);

    // 5. disable_mfa with correct password but NO code must return 401
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/security")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .header(axum::http::header::ORIGIN, &cfg.app_origin)
                .body(Body::from(
                    json!({ "action": "disable_mfa", "currentPassword": pw }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 6. disable_mfa with password + valid TOTP (different step or +30s) succeeds, bumps sessionVersion, re-issues cookie
    let next_code = generate_totp_code(&secret, Utc::now().timestamp_millis() + 30_000, 30);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/security")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .header(axum::http::header::ORIGIN, &cfg.app_origin)
                .body(Body::from(
                    json!({ "action": "disable_mfa", "currentPassword": pw, "code": next_code })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    if let Some(set_cookie) = res
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
    {
        cookie = set_cookie.split(';').next().unwrap().to_string();
    }

    // 7. change_password re-issues cookie and writes PASSWORD_CHANGED audit
    let new_pw = "AnotherStrongPass456!";
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/security")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .header(axum::http::header::ORIGIN, &cfg.app_origin)
                .body(Body::from(
                    json!({ "action": "change_password", "currentPassword": pw, "newPassword": new_pw }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        res.headers().get("set-cookie").is_some(),
        "change_password must re-issue session cookie"
    );

    // Verify audit rows
    for action in [
        "MFA_SETUP_STARTED",
        "MFA_ENABLED",
        "MFA_DISABLED",
        "PASSWORD_CHANGED",
    ] {
        let count: (i64,) = sqlx::query_as(
            r#"SELECT COUNT(*) FROM "AuditLogEntry" WHERE "entityId" = $1 AND action = $2"#,
        )
        .bind(&user_id)
        .bind(action)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count.0, 1, "Expected 1 audit row for {action}");
    }
}
