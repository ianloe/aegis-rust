mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_r2_h2_owner_cannot_self_approve_governance_controls() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let org_row: (String,) = sqlx::query_as(r#"SELECT id FROM "Organisation" LIMIT 1"#)
        .fetch_one(&pool)
        .await
        .unwrap();
    let bu_id = format!("bu-h2-{suffix}");
    sqlx::query(
        r#"INSERT INTO "BusinessUnit" (id, "organisationId", code, name, country, "createdAt", "updatedAt") VALUES ($1, $2, $3, $4, 'Singapore', NOW(), NOW())"#,
    )
    .bind(&bu_id)
    .bind(&org_row.0)
    .bind(format!("BU-H2-{}", &suffix[..8]))
    .bind("BU H2")
    .execute(&pool)
    .await
    .unwrap();

    let (owner_id, owner_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("owner-h2-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::AssetOwner,
        Some(&bu_id),
    )
    .await;
    let (_gov_id, gov_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("gov-h2-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::GovernanceOffice,
        None,
    )
    .await;
    let (_admin_id, admin_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("admin-h2-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Admin,
        None,
    )
    .await;

    // 1. Owner creates an asset requesting PRODUCTION + AUTONOMOUS; must start at IDEA + ASSISTIVE.
    let asset_code = format!("AI-H2-{}", &suffix[..8]);
    let res_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/assets")
                .header(header::COOKIE, &owner_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "assetCode": asset_code,
                        "name": "Self-Approval Test Asset",
                        "businessUnitId": bu_id,
                        "lifecycleStage": "PRODUCTION",
                        "autonomyLevel": "AUTONOMOUS",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_create.status(), StatusCode::CREATED);
    let created_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_create.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let asset_id = created_json["asset"]["id"].as_str().unwrap().to_string();

    let stage_row: (String, String) = sqlx::query_as(
        r#"SELECT "lifecycleStage"::text, "autonomyLevel"::text FROM "AIAsset" WHERE id = $1"#,
    )
    .bind(&asset_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stage_row.0, "IDEA");
    assert_eq!(stage_row.1, "ASSISTIVE");

    // 2. Owner PATCH to PRODUCTION -> 409 Conflict and DB unchanged.
    let res_patch_stage = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/assets/{asset_id}"))
                .header(header::COOKIE, &owner_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "lifecycleStage": "PRODUCTION" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_patch_stage.status(), StatusCode::CONFLICT);
    let stage_after: (String,) =
        sqlx::query_as(r#"SELECT "lifecycleStage"::text FROM "AIAsset" WHERE id = $1"#)
            .bind(&asset_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stage_after.0, "IDEA");

    // Admin without reason -> 409; Admin with reason -> 200 and ASSET_STAGE_OVERRIDE audit.
    let res_admin_no_reason = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/assets/{asset_id}"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "lifecycleStage": "PILOT" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_admin_no_reason.status(), StatusCode::CONFLICT);

    let res_admin_reason = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/assets/{asset_id}"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "lifecycleStage": "PILOT", "reason": "Emergency pilot override" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_admin_reason.status(), StatusCode::OK);
    let override_audit: (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "AuditLogEntry" WHERE "entityId" = $1 AND action = 'ASSET_STAGE_OVERRIDE'"#,
    )
    .bind(&asset_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(override_audit.0, 1);

    // 3. Owner budget change -> 403 Forbidden.
    let res_budget = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/assets/{asset_id}"))
                .header(header::COOKIE, &owner_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "quarterlyBudgetAmount": 999999.0 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_budget.status(), StatusCode::FORBIDDEN);

    // 4. Owner creates MCP policy with isApproved: true -> stored as false, and telemetry is flagged.
    let res_mcp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/assurance")
                .header(header::COOKIE, &owner_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "kind": "MCP",
                        "assetId": asset_id,
                        "serverName": "test-mcp",
                        "allowedTools": ["read_docs"],
                        "isApproved": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_mcp.status(), StatusCode::CREATED);
    let mcp_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_mcp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let mcp_id = mcp_json["id"].as_str().unwrap().to_string();
    let mcp_row: (bool,) =
        sqlx::query_as(r#"SELECT "isApproved" FROM "McpServerPolicy" WHERE id = $1"#)
            .bind(&mcp_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        !mcp_row.0,
        "Owner-created MCP policy must default to isApproved = false"
    );

    // Telemetry call against unapproved MCP policy is flagged BLOCKED.
    let res_proto = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/telemetry/mcp-a2a")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "protocol": "MCP",
                        "assetCode": asset_code,
                        "targetName": "test-mcp",
                        "operation": "read_docs",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_proto.status(), StatusCode::OK);
    let proto_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_proto.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(proto_json["allowed"], false);

    // 5. Owner-created PolicyException starts as PENDING with approvedBy NULL, and cannot be approved by same user.
    let res_exc = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/assurance")
                .header(header::COOKIE, &owner_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "kind": "EXCEPTION",
                        "assetId": asset_id,
                        "title": "Owner Exception",
                        "businessUnit": "BU H2",
                        "justification": "Need temporary exception",
                        "compensatingControls": "Manual review",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_exc.status(), StatusCode::CREATED);
    let exc_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_exc.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let exc_id = exc_json["id"].as_str().unwrap().to_string();
    let exc_row: (String, Option<String>, Option<String>) = sqlx::query_as(
        r#"SELECT status::text, "approvedBy", "requestedById" FROM "PolicyException" WHERE id = $1"#,
    )
    .bind(&exc_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(exc_row.0, "PENDING");
    assert!(exc_row.1.is_none());
    assert_eq!(exc_row.2.as_deref(), Some(owner_id.as_str()));

    // Same user (owner) cannot approve it -> 403.
    let res_owner_approve = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/assurance")
                .header(header::COOKIE, &owner_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "kind": "EXCEPTION",
                        "id": exc_id,
                        "action": "approve",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_owner_approve.status(), StatusCode::FORBIDDEN);

    // Governance Office can approve it -> 200 and status becomes ACTIVE.
    let res_gov_approve = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/assurance")
                .header(header::COOKIE, &gov_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "kind": "EXCEPTION",
                        "id": exc_id,
                        "action": "approve",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_gov_approve.status(), StatusCode::OK);
    let exc_after: (String, Option<String>) =
        sqlx::query_as(r#"SELECT status::text, "approvedBy" FROM "PolicyException" WHERE id = $1"#)
            .bind(&exc_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(exc_after.0, "ACTIVE");
    assert!(exc_after.1.is_some());
}
