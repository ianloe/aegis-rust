mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_r2_h3_asset_csv_import_bu_isolation_and_risks_audit() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let org_row: (String,) = sqlx::query_as(r#"SELECT id FROM "Organisation" LIMIT 1"#)
        .fetch_one(&pool)
        .await
        .unwrap();

    let bu_a = format!("bu-a-h3-{suffix}");
    let bu_b = format!("bu-b-h3-{suffix}");
    for (id, code, name) in [
        (&bu_a, format!("BUA-{}", &suffix[..6]), "BU A"),
        (&bu_b, format!("BUB-{}", &suffix[..6]), "BU B"),
    ] {
        sqlx::query(
            r#"INSERT INTO "BusinessUnit" (id, "organisationId", code, name, country, "createdAt", "updatedAt") VALUES ($1, $2, $3, $4, 'Singapore', NOW(), NOW())"#,
        )
        .bind(id)
        .bind(&org_row.0)
        .bind(code)
        .bind(name)
        .execute(&pool)
        .await
        .unwrap();
    }

    let (owner_a_id, cookie_a) = common::create_test_user(
        &pool,
        &cfg,
        &format!("owner-a-h3-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::AssetOwner,
        Some(&bu_a),
    )
    .await;
    let (owner_b_id, cookie_b) = common::create_test_user(
        &pool,
        &cfg,
        &format!("owner-b-h3-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::AssetOwner,
        Some(&bu_b),
    )
    .await;

    // Seed an asset in BU B owned by Owner B.
    let target_code = format!("AI-BUB-{}", &suffix[..6]);
    let target_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "AIAsset"
          (id, "assetCode", name, description, "assetType", "businessUnitId", country,
           "ownerId", "lifecycleStage", "autonomyLevel", "isAgent", "createdAt", "updatedAt")
        VALUES ($1, $2, 'Original BU B Asset', '', 'COPILOT', $3, 'Singapore', $4, 'IDEA', 'ASSISTIVE', false, NOW(), NOW())
        "#,
    )
    .bind(&target_id)
    .bind(&target_code)
    .bind(&bu_b)
    .bind(&owner_b_id)
    .execute(&pool)
    .await
    .unwrap();

    // 1. Owner A imports CSV referencing BU B's assetCode AND a new asset in BU A.
    let new_code = format!("AI-BUA-{}", &suffix[..6]);
    let csv_payload = format!(
        "assetCode,name,lifecycleStage,autonomyLevel\n{target_code},Hijacked Name,PRODUCTION,AUTONOMOUS\n{new_code},Owner A New Asset,PRODUCTION,AUTONOMOUS\n"
    );
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/assets/import")
                .header(header::COOKIE, &cookie_a)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "csv": csv_payload }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["imported"], 1);
    assert_eq!(body["errors"].as_array().unwrap().len(), 1);

    // BU B asset must remain unchanged.
    let bub_row: (String,) = sqlx::query_as(r#"SELECT name FROM "AIAsset" WHERE id = $1"#)
        .bind(&target_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(bub_row.0, "Original BU B Asset");

    // New asset must land in Owner A's BU with ownerId = owner_a_id and IDEA/ASSISTIVE.
    let bua_row: (String, Option<String>, String, String) = sqlx::query_as(
        r#"SELECT "businessUnitId", "ownerId", "lifecycleStage"::text, "autonomyLevel"::text FROM "AIAsset" WHERE "assetCode" = $1"#,
    )
    .bind(&new_code)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bua_row.0, bu_a);
    assert_eq!(bua_row.1.as_deref(), Some(owner_a_id.as_str()));
    assert_eq!(bua_row.2, "IDEA");
    assert_eq!(bua_row.3, "ASSISTIVE");

    // 2. import_risks_csv writes a RISKS_IMPORTED audit row.
    let risk_csv = format!(
        "assetCode,riskCode,title\n{target_code},RSK-H3-{},Imported Risk\n",
        &suffix[..6]
    );
    let res_risk = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/risks/import")
                .header(header::COOKIE, &cookie_b)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "csv": risk_csv }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_risk.status(), StatusCode::OK);
    let risk_audit: (i64,) =
        sqlx::query_as(r#"SELECT COUNT(*) FROM "AuditLogEntry" WHERE action = 'RISKS_IMPORTED'"#)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(risk_audit.0, 1);
}
