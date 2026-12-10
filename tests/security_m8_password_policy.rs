mod common;

use aegis_rust::{config::AppConfig, db::seed::seed_reference_config};
use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_m8_password_policy_and_must_change_password() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let (_admin_id, admin_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("m8-admin-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Admin,
        None,
    )
    .await;

    // 1. Short password rejected with 400.
    let res_short = app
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
                        "email": format!("short-{suffix}@example.com"),
                        "name": "Short",
                        "roleCode": "AUDITOR",
                        "password": "short"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_short.status(), StatusCode::BAD_REQUEST);

    // 2. Common password rejected with 400.
    let res_common = app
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
                        "email": format!("common-{suffix}@example.com"),
                        "name": "Common",
                        "roleCode": "AUDITOR",
                        "password": "password1234"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_common.status(), StatusCode::BAD_REQUEST);

    // 2b. R2-M2: Stem-derived & breach-derived 12+ character passwords must be rejected.
    for weak in ["Password1234!", "qwertyuiop12", "iloveyou2024"] {
        assert!(
            aegis_rust::auth::password_policy::validate_new_password(weak, "user@example.com")
                .is_err(),
            "Expected weak password {weak} to be rejected"
        );
    }

    // 3. Startup seeding with placeholder admin password fails.
    let mut bad_cfg: AppConfig = cfg.clone();
    bad_cfg.initial_admin_email = format!("new-init-{suffix}@example.com");
    bad_cfg.initial_admin_password = Some("CHANGE_ME_ADMIN_PASSWORD".to_string());
    assert!(
        seed_reference_config(&pool, &bad_cfg).await.is_err(),
        "Placeholder INITIAL_ADMIN_PASSWORD must fail seeding"
    );

    // 4. Admin-created user has mustChangePassword = true and is restricted until changed.
    let user_email = format!("mustchg-{suffix}@example.com");
    let init_pw = "ValidTempPass!9876";
    let res_create = app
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
                        "email": user_email,
                        "name": "Must Change",
                        "roleCode": "AUDITOR",
                        "password": init_pw
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_create.status(), StatusCode::CREATED);

    let res_login = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "email": user_email,
                        "password": init_pw
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_login.status(), StatusCode::OK);
    let set_cookie = res_login
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Blocked on /api/assets while mustChangePassword is true.
    let res_blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/assets")
                .header(header::COOKIE, &set_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_blocked.status(), StatusCode::FORBIDDEN);

    // Allowed on /api/auth/security to change password.
    let res_chg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/security")
                .header(header::COOKIE, &set_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "action": "change_password",
                        "currentPassword": init_pw,
                        "newPassword": "BrandNewUniquePassword!777"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_chg.status(), StatusCode::OK);
    let new_cookie = res_chg
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Now /api/assets succeeds.
    let res_ok = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/assets")
                .header(header::COOKIE, &new_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_ok.status(), StatusCode::OK);
}
