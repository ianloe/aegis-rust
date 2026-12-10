mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use tower::ServiceExt;

#[tokio::test]
async fn test_m7_sso_stubs_return_501() {
    let Some((app, _pool, _cfg)) = common::setup_test_app().await else {
        return;
    };

    for (method, uri) in [("GET", "/api/auth/sso"), ("GET", "/api/auth/sso/callback")] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::NOT_IMPLEMENTED,
            "{method} {uri} must return 501 Not Implemented"
        );
    }
}
