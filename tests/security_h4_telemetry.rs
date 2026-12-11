mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_h4_telemetry_key_least_privilege_and_discovery_validation() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let bu_id: (String,) = sqlx::query_as(r#"SELECT id FROM "BusinessUnit" LIMIT 1"#)
        .fetch_one(&pool)
        .await
        .unwrap();
    let suffix = uuid::Uuid::new_v4().to_string();
    let (admin_id, admin_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("h4-admin-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Admin,
        Some(&bu_id.0),
    )
    .await;

    let asset_code = format!("H4-AST-{}", &suffix[..8]);
    let asset_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "AIAsset" (id, "assetCode", name, description, "assetType", "businessUnitId", country, "ownerId", "createdAt", "updatedAt")
        VALUES ($1, $2, 'H4 Asset', 'Desc', 'COPILOT', $3, 'SG', $4, NOW(), NOW())
        "#,
    )
    .bind(&asset_id)
    .bind(&asset_code)
    .bind(&bu_id.0)
    .bind(&admin_id)
    .execute(&pool)
    .await
    .unwrap();

    // 1. Key created without allowedAssetCodes is rejected with 400.
    let res_no_assets = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/telemetry/keys")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "Missing scope" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_no_assets.status(), StatusCode::BAD_REQUEST);

    // 2. Wildcard "*" without allowAllAssets: true is rejected with 400.
    let res_wildcard = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/telemetry/keys")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "Wildcard", "allowedAssetCodes": ["*"] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_wildcard.status(), StatusCode::BAD_REQUEST);

    // 3. Key scoped to asset_code (default scopes: telemetry:ingest, gate:read) -> 201.
    let res_scoped = app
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
                        "name": "Scoped Key",
                        "allowedAssetCodes": [asset_code]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_scoped.status(), StatusCode::CREATED);
    let body_bytes = axum::body::to_bytes(res_scoped.into_body(), usize::MAX)
        .await
        .unwrap();
    let scoped_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    let raw_key = scoped_json["key"]["rawKey"].as_str().unwrap().to_string();

    // Key without discovery:ingest gets 403 on /api/discovery/ingest.
    let res_disc = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/discovery/ingest")
                .header(header::AUTHORIZATION, format!("Bearer {raw_key}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "domain": "api.openai.com", "businessUnit": "BU-A" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_disc.status(), StatusCode::FORBIDDEN);

    // Key without telemetry:pydantic gets 403 on /api/telemetry/pydantic.
    let res_pyd = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/telemetry/pydantic")
                .header(header::AUTHORIZATION, format!("Bearer {raw_key}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "assetCode": asset_code, "runId": "r1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_pyd.status(), StatusCode::FORBIDDEN);

    // Key with gate:read gets 200 on /api/assets/{code}/gate.
    let res_gate = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/assets/{asset_code}/gate"))
                .header(header::AUTHORIZATION, format!("Bearer {raw_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_gate.status(), StatusCode::OK);

    // R2-L1: expiresInDays > 365 is rejected with 400, and default expiresAt is set (~90 days).
    let key_exp: (Option<chrono::DateTime<chrono::Utc>>,) = sqlx::query_as(
        r#"SELECT "expiresAt" FROM "TelemetryApiKey" WHERE "createdById" = $1 LIMIT 1"#,
    )
    .bind(&admin_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(key_exp.0.is_some(), "Default 90-day expiry must be set");

    let res_too_long = app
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
                        "name": "Too Long",
                        "allowedAssetCodes": [asset_code],
                        "expiresInDays": 400
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_too_long.status(), StatusCode::BAD_REQUEST);

    // R2-L1: Deactivating the creator invalidates the telemetry key (401).
    sqlx::query(r#"UPDATE "User" SET "isActive" = false WHERE id = $1"#)
        .bind(&admin_id)
        .execute(&pool)
        .await
        .unwrap();
    let res_deactivated = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/assets/{asset_code}/gate"))
                .header(header::AUTHORIZATION, format!("Bearer {raw_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_deactivated.status(), StatusCode::UNAUTHORIZED);
}
