mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use tower::ServiceExt;

#[tokio::test]
async fn test_m2_logout_revokes_session_token() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let (_uid, cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("m2-user-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Executive,
        None,
    )
    .await;

    // 1. Before logout, /api/auth/me succeeds.
    let res_me_before = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/auth/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_me_before.status(), StatusCode::OK);

    // 2. Call logout.
    let res_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/logout")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_logout.status(), StatusCode::OK);

    // 3. Replaying the captured cookie must return 401.
    let res_me_after = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/auth/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_me_after.status(), StatusCode::UNAUTHORIZED);
}
