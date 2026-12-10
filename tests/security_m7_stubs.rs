mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use tower::ServiceExt;

#[tokio::test]
async fn test_m7_passkey_and_sso_stubs_return_501() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let (_uid, cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("m7-user-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Executive,
        None,
    )
    .await;

    for (method, uri) in [
        ("POST", "/api/auth/passkey/verify"),
        ("POST", "/api/auth/passkey/options"),
        ("GET", "/api/auth/sso"),
        ("GET", "/api/auth/sso/callback"),
    ] {
        let mut req = Request::builder().method(method).uri(uri);
        if method == "POST" {
            req = req
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, &cfg.app_origin);
        }
        let res = app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::NOT_IMPLEMENTED,
            "{method} {uri} must return 501 Not Implemented"
        );
    }
}
