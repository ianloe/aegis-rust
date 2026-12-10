mod common;

use aegis_rust::models::RoleCode;
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use serde_json::{Value, json};
use tower::ServiceExt;

#[tokio::test]
async fn test_h2_business_unit_scoping_and_gate_relaxation() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        eprintln!("Skipping DB integration test (no reachable PostgreSQL)");
        return;
    };

    let org_id: (String,) = sqlx::query_as(r#"SELECT id FROM "Organisation" LIMIT 1"#)
        .fetch_one(&pool)
        .await
        .unwrap();

    let bu_a = uuid::Uuid::new_v4().to_string();
    let bu_b = uuid::Uuid::new_v4().to_string();
    for (id, code, name) in [
        (&bu_a, format!("BU-A-{}", &bu_a[..6]), "BU Alpha"),
        (&bu_b, format!("BU-B-{}", &bu_b[..6]), "BU Beta"),
    ] {
        sqlx::query(
            r#"INSERT INTO "BusinessUnit" (id, "organisationId", code, name, country, "createdAt", "updatedAt") VALUES ($1, $2, $3, $4, 'Singapore', NOW(), NOW())"#,
        )
        .bind(id)
        .bind(&org_id.0)
        .bind(&code)
        .bind(name)
        .execute(&pool)
        .await
        .unwrap();
    }

    let owner_a_email = format!("owner-a-{}@example.org", uuid::Uuid::new_v4());
    let owner_b_email = format!("owner-b-{}@example.org", uuid::Uuid::new_v4());
    let (owner_a_id, cookie_a) = common::create_test_user(
        &pool,
        &cfg,
        &owner_a_email,
        "StrongPass123!",
        RoleCode::AssetOwner,
        Some(&bu_a),
    )
    .await;
    let (owner_b_id, _cookie_b) = common::create_test_user(
        &pool,
        &cfg,
        &owner_b_email,
        "StrongPass123!",
        RoleCode::AssetOwner,
        Some(&bu_b),
    )
    .await;

    let asset_a = uuid::Uuid::new_v4().to_string();
    let asset_b = uuid::Uuid::new_v4().to_string();
    let code_a = format!("AI-A-{}", &asset_a[..6]);
    let code_b = format!("AI-B-{}", &asset_b[..6]);

    sqlx::query(
        r#"INSERT INTO "AIAsset" (id, "assetCode", name, description, "assetType", "businessUnitId", country, "ownerId", "runtimeGateStatus", "createdAt", "updatedAt") VALUES ($1, $2, 'Asset A', 'Desc', 'COPILOT', $3, 'Singapore', $4, 'SUSPENDED', NOW(), NOW())"#,
    )
    .bind(&asset_a)
    .bind(&code_a)
    .bind(&bu_a)
    .bind(&owner_a_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"INSERT INTO "AIAsset" (id, "assetCode", name, description, "assetType", "businessUnitId", country, "ownerId", "runtimeGateStatus", "createdAt", "updatedAt") VALUES ($1, $2, 'Asset B', 'Desc', 'COPILOT', $3, 'Singapore', $4, 'ALLOW', NOW(), NOW())"#,
    )
    .bind(&asset_b)
    .bind(&code_b)
    .bind(&bu_b)
    .bind(&owner_b_id)
    .execute(&pool)
    .await
    .unwrap();

    // Seed BU-B records (Risk, Incident, Cost, BOM, Evidence, Vendor)
    let risk_b = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"INSERT INTO "Risk" (id, "riskCode", "assetId", title, description, category, cause, "impactDescription", "inherentLikelihood", "inherentImpact", "residualLikelihood", "residualImpact", "ownerId", treatment, "reviewDate", status, "createdAt", "updatedAt") VALUES ($1, $2, $3, 'Risk B', '', 'OPERATIONAL', 'c', 'i', 3, 3, 2, 2, $4, 'MITIGATE', NOW(), 'OPEN', NOW(), NOW())"#,
    )
    .bind(&risk_b)
    .bind(format!("RSK-B-{}", &risk_b[..6]))
    .bind(&asset_b)
    .bind(&owner_b_id)
    .execute(&pool)
    .await
    .unwrap();

    let inc_b = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"INSERT INTO "Incident" (id, "incidentCode", "assetId", title, "isNearMiss", "occurredAt", severity, description, status, "reportedById", "createdAt", "updatedAt") VALUES ($1, $2, $3, 'Inc B', false, NOW(), 'HIGH', 'desc', 'OPEN', $4, NOW(), NOW())"#,
    )
    .bind(&inc_b)
    .bind(format!("INC-B-{}", &inc_b[..6]))
    .bind(&asset_b)
    .bind(&owner_b_id)
    .execute(&pool)
    .await
    .unwrap();

    let cost_b = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"INSERT INTO "CostItem" (id, "assetId", category, description, amount, currency, quarter, "createdAt", "updatedAt") VALUES ($1, $2, 'BUILD', 'Cost B', 100.0, 'SGD', '2026-Q4', NOW(), NOW())"#,
    )
    .bind(&cost_b)
    .bind(&asset_b)
    .execute(&pool)
    .await
    .unwrap();

    let bom_b = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"INSERT INTO "AiBomComponent" (id, "assetId", "componentType", name, version, "isApproved", "createdAt", "updatedAt") VALUES ($1, $2, 'MODEL', 'SecretModelB', '1.0', true, NOW(), NOW())"#,
    )
    .bind(&bom_b)
    .bind(&asset_b)
    .execute(&pool)
    .await
    .unwrap();

    let ev_b = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"INSERT INTO "Evidence" (id, title, type, url, "entityType", "entityId", "uploadedById", "createdAt") VALUES ($1, 'Ev B', 'LINK', 'https://example.com', 'AI_ASSET', $2, $3, NOW())"#,
    )
    .bind(&ev_b)
    .bind(&asset_b)
    .bind(&owner_b_id)
    .execute(&pool)
    .await
    .unwrap();

    // 1. Asset Owner A cannot relax SUSPENDED gate on their own Asset A
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/assets/{asset_a}/gate"))
                .header("content-type", "application/json")
                .header("cookie", &cookie_a)
                .header(axum::http::header::ORIGIN, &cfg.app_origin)
                .body(Body::from(
                    json!({ "runtimeGateStatus": "ALLOW" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::FORBIDDEN,
        "Asset Owner must not relax SUSPENDED gate"
    );

    // 2. Table-driven cross-BU write/delete checks against BU-B
    let cross_bu_cases = vec![
        (
            Method::GET,
            format!("/api/assets/{asset_b}"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            Method::GET,
            format!("/api/assets/{asset_b}/gate"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            Method::PATCH,
            format!("/api/assets/{asset_b}/gate"),
            Some(json!({ "runtimeGateStatus": "ALLOW" })),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::PATCH,
            "/api/risks".to_string(),
            Some(json!({ "id": risk_b, "status": "CLOSED" })),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::PATCH,
            "/api/incidents".to_string(),
            Some(json!({ "id": inc_b, "status": "CLOSED" })),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::POST,
            "/api/roi".to_string(),
            Some(
                json!({ "itemType": "COST", "assetId": asset_b, "category": "BUILD", "description": "x", "amount": 10, "quarter": "2026-Q4" }),
            ),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::DELETE,
            format!("/api/roi?id={cost_b}&itemType=COST"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            Method::POST,
            "/api/assurance".to_string(),
            Some(json!({ "kind": "BOM", "assetId": asset_b, "name": "x" })),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::DELETE,
            format!("/api/assurance?kind=BOM&id={bom_b}"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            Method::DELETE,
            format!("/api/evidence?id={ev_b}"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            Method::POST,
            "/api/vendors".to_string(),
            Some(json!({ "assetId": asset_b, "vendorName": "V", "dataResidency": "SG" })),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::POST,
            "/api/frame/authority".to_string(),
            Some(
                json!({ "assetId": asset_b, "decisionType": "AUTONOMOUS", "scopeDescription": "x" }),
            ),
            StatusCode::FORBIDDEN,
        ),
    ];

    for (method, uri, body_opt, expected) in cross_bu_cases {
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(&uri)
            .header("cookie", &cookie_a)
            .header(axum::http::header::ORIGIN, &cfg.app_origin);
        let body = if let Some(b) = body_opt {
            builder = builder.header("content-type", "application/json");
            Body::from(b.to_string())
        } else {
            Body::empty()
        };
        let res = app
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            expected,
            "Cross-BU check failed for {method} {uri}"
        );
    }

    // 3. List endpoints for Owner A must not leak BU-B records
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/risks")
                .header("cookie", &cookie_a)
                .header(axum::http::header::ORIGIN, &cfg.app_origin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = http_body_util::BodyExt::collect(res.into_body())
        .await
        .unwrap()
        .to_bytes();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let risks = v["risks"].as_array().unwrap();
    assert!(
        !risks.iter().any(|r| r["id"] == risk_b),
        "BU-B risk leaked in /api/risks"
    );
}
