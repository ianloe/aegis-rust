mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_r2_m7_maker_checker_separation_and_self_approval_config() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let org_row: (String,) = sqlx::query_as(r#"SELECT id FROM "Organisation" LIMIT 1"#)
        .fetch_one(&pool)
        .await
        .unwrap();
    let bu_id = format!("bu-m7-{suffix}");
    sqlx::query(
        r#"INSERT INTO "BusinessUnit" (id, "organisationId", code, name, country, "createdAt", "updatedAt") VALUES ($1, $2, $3, 'BU M7', 'Singapore', NOW(), NOW())"#,
    )
    .bind(&bu_id)
    .bind(&org_row.0)
    .bind(format!("BUM7-{}", &suffix[..6]))
    .execute(&pool)
    .await
    .unwrap();

    let (gov_a_id, gov_a_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("gov-a-m7-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::GovernanceOffice,
        Some(&bu_id),
    )
    .await;
    let (_gov_b_id, gov_b_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("gov-b-m7-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::GovernanceOffice,
        Some(&bu_id),
    )
    .await;

    let asset_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "AIAsset"
          (id, "assetCode", name, description, "assetType", "businessUnitId", country,
           "ownerId", "lifecycleStage", "autonomyLevel", "isAgent", "createdAt", "updatedAt")
        VALUES ($1, $2, 'M7 Test Asset', '', 'COPILOT', $3, 'Singapore', $4, 'IDEA', 'ASSISTIVE', false, NOW(), NOW())
        "#,
    )
    .bind(&asset_id)
    .bind(format!("AI-M7-{}", &suffix[..6]))
    .bind(&bu_id)
    .bind(&gov_a_id)
    .execute(&pool)
    .await
    .unwrap();

    // 1. Stage-gate request created by gov_a cannot be approved by gov_a (409), can be approved by gov_b (200).
    let gate_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "StageGateRequest"
          (id, "assetId", "currentLifecycleStage", "targetLifecycleStage",
           "currentAutonomyLevel", "targetAutonomyLevel", "requestedById", "readinessSnapshotJson", status, "createdAt", "updatedAt")
        VALUES ($1, $2, 'IDEA', 'PILOT', 'ASSISTIVE', 'HUMAN_IN_THE_LOOP', $3, '{"checks":[]}'::jsonb, 'PENDING', NOW(), NOW())
        "#,
    )
    .bind(&gate_id)
    .bind(&asset_id)
    .bind(&gov_a_id)
    .execute(&pool)
    .await
    .unwrap();

    let res_self_gate = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/gates")
                .header(header::COOKIE, &gov_a_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "id": gate_id, "status": "APPROVED" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_self_gate.status(), StatusCode::CONFLICT);

    let res_other_gate = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/gates")
                .header(header::COOKIE, &gov_b_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "id": gate_id, "status": "APPROVED" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_other_gate.status(), StatusCode::OK);

    // 2. AAEF appraisal assessed by gov_a cannot be signed off by gov_a (409).
    let appraisal_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "AaefAppraisal"
          (id, "assetId", "cycleType", "dueDate", "assessorId", status, "createdAt", "updatedAt")
        VALUES ($1, $2, 'QUARTERLY', NOW() + INTERVAL '30 days', $3, 'COMPLETED', NOW(), NOW())
        "#,
    )
    .bind(&appraisal_id)
    .bind(&asset_id)
    .bind(&gov_a_id)
    .execute(&pool)
    .await
    .unwrap();

    let res_self_appraisal = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/aaef/appraisals")
                .header(header::COOKIE, &gov_a_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "appraisalId": appraisal_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_self_appraisal.status(), StatusCode::CONFLICT);

    // 3. Boundary breach reported by gov_a cannot be closed by gov_a (409).
    let breach_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "BoundaryBreach"
          (id, "assetId", "occurredAt", severity, description, status, "reportedById", "createdAt", "updatedAt")
        VALUES ($1, $2, NOW(), 'HIGH', 'Test breach', 'OPEN', $3, NOW(), NOW())
        "#,
    )
    .bind(&breach_id)
    .bind(&asset_id)
    .bind(&gov_a_id)
    .execute(&pool)
    .await
    .unwrap();

    let res_self_breach = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/aaef/breaches")
                .header(header::COOKIE, &gov_a_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "id": breach_id, "closureNotes": "Self-closed" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_self_breach.status(), StatusCode::CONFLICT);

    // 4. Setting allowSelfApproval = true allows self-close and audits SELF_APPROVED.
    sqlx::query(
        r#"UPDATE "GovernanceConfig" SET "valueJson" = 'true'::jsonb WHERE key = 'allowSelfApproval'"#,
    )
    .execute(&pool)
    .await
    .unwrap();

    let res_self_breach_ok = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/aaef/breaches")
                .header(header::COOKIE, &gov_a_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "id": breach_id, "closureNotes": "Self-closed with config" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_self_breach_ok.status(), StatusCode::OK);

    let self_audit: (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "AuditLogEntry" WHERE action = 'SELF_APPROVED' AND "entityId" = $1"#,
    )
    .bind(&breach_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(self_audit.0, 1);
}
