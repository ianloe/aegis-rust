mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use tower::ServiceExt;

#[tokio::test]
async fn test_l3_unauthenticated_gate_returns_401_for_unknown_asset() {
    let Some((app, _pool, _cfg)) = common::setup_test_app().await else {
        return;
    };

    let res = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/assets/NONEXISTENT-CODE/gate")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}
