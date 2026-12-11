mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_h3_audit_coverage_guards_and_rollback() {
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
        &format!("h3-admin-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Admin,
        Some(&bu_id.0),
    )
    .await;

    // Seed an asset and a risk for update tests.
    let asset_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "AIAsset" (id, "assetCode", name, description, "assetType", "businessUnitId", country, "ownerId", "createdAt", "updatedAt")
        VALUES ($1, $2, 'H3 Asset', 'Desc', 'COPILOT', $3, 'SG', $4, NOW(), NOW())
        "#,
    )
    .bind(&asset_id)
    .bind(format!("H3-AST-{}", &suffix[..8]))
    .bind(&bu_id.0)
    .bind(&admin_id)
    .execute(&pool)
    .await
    .unwrap();

    let risk_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "Risk" (id, "riskCode", "assetId", title, description, category, cause, "impactDescription", "inherentLikelihood", "inherentImpact", "residualLikelihood", "residualImpact", "ownerId", treatment, "reviewDate", status, "createdAt", "updatedAt")
        VALUES ($1, $2, $3, 'Initial Risk Title', 'Desc', 'OPERATIONAL', 'Cause', 'Impact', 3, 3, 2, 2, $4, 'MITIGATE', NOW() + INTERVAL '30 days', 'OPEN', NOW(), NOW())
        "#,
    )
    .bind(&risk_id)
    .bind(format!("H3-RSK-{}", &suffix[..8]))
    .bind(&asset_id)
    .bind(&admin_id)
    .execute(&pool)
    .await
    .unwrap();

    // 1. Admin creates a user -> USER_CREATED audit row.
    let new_email = format!("h3-new-{suffix}@example.com");
    let res = app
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
                        "email": new_email,
                        "name": "H3 User",
                        "roleCode": "AUDITOR",
                        "password": "VeryStrongPassword!234"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let body_bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let created_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    let created_user_id = created_json["id"].as_str().unwrap().to_string();

    let count_user_created: (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "AuditLogEntry" WHERE action = 'USER_CREATED' AND "entityId" = $1"#,
    )
    .bind(&created_user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count_user_created.0, 1, "USER_CREATED must be audited");

    // Duplicate email -> 409 Conflict (not 500).
    let res_dup = app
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
                        "email": new_email,
                        "name": "Dup User",
                        "roleCode": "AUDITOR",
                        "password": "VeryStrongPassword!234"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_dup.status(), StatusCode::CONFLICT);

    // 2. Admin cannot demote or deactivate themselves.
    let res_self = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/users")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "id": admin_id,
                        "isActive": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(res_self.status().is_client_error());

    // 3. Patch created user role -> USER_ROLE_CHANGED with before/afterState.
    let res_patch_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/users")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "id": created_user_id,
                        "roleCode": "EXECUTIVE"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_patch_user.status(), StatusCode::OK);
    let user_audit: Option<(Option<serde_json::Value>, Option<serde_json::Value>)> =
        sqlx::query_as(
            r#"SELECT "beforeState", "afterState" FROM "AuditLogEntry" WHERE action = 'USER_ROLE_CHANGED' AND "entityId" = $1"#,
        )
        .bind(&created_user_id)
        .fetch_optional(&pool)
        .await
        .unwrap();
    let (before_u, after_u) = user_audit.expect("USER_ROLE_CHANGED audit row missing");
    assert_eq!(before_u.unwrap()["role"], "AUDITOR");
    assert_eq!(after_u.unwrap()["role"], "EXECUTIVE");

    // 4. PATCH /api/ai/config -> AI_CONFIG_UPDATED, never stores apiKey.
    let res_ai = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/ai/config")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "provider": "OPENAI",
                        "model": "gpt-4o-mini",
                        "apiKey": "sk-secret-do-not-audit",
                        "currentPassword": "StrongPass123!@#"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_ai.status(), StatusCode::OK);
    let ai_audit: Option<(Option<serde_json::Value>,)> = sqlx::query_as(
        r#"SELECT "afterState" FROM "AuditLogEntry" WHERE action = 'AI_CONFIG_UPDATED' ORDER BY "createdAt" DESC LIMIT 1"#,
    )
    .fetch_optional(&pool)
    .await
    .unwrap();
    let ai_after = ai_audit
        .expect("AI_CONFIG_UPDATED audit row missing")
        .0
        .unwrap();
    assert!(!ai_after.to_string().contains("sk-secret-do-not-audit"));

    // 5. PATCH /api/risks -> RISK_UPDATED with beforeState/afterState.
    let res_risk = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/risks")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "id": risk_id,
                        "status": "MITIGATING",
                        "residualLikelihood": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_risk.status(), StatusCode::OK);
    let risk_audit: Option<(Option<serde_json::Value>, Option<serde_json::Value>)> =
        sqlx::query_as(
            r#"SELECT "beforeState", "afterState" FROM "AuditLogEntry" WHERE action = 'RISK_UPDATED' AND "entityId" = $1"#,
        )
        .bind(&risk_id)
        .fetch_optional(&pool)
        .await
        .unwrap();
    let (before_r, after_r) = risk_audit.expect("RISK_UPDATED audit row missing");
    assert_eq!(before_r.unwrap()["status"], "OPEN");
    assert_eq!(after_r.unwrap()["status"], "MITIGATING");

    // 6. Atomic rollback test: force audit insert failure via trigger and verify mutation rolls back.
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION test_h3_fail_audit() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'simulated audit failure';
        END;
        $$ LANGUAGE plpgsql;
        "#,
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        r#"CREATE TRIGGER test_h3_fail_audit_trg BEFORE INSERT ON "AuditLogEntry" FOR EACH ROW EXECUTE FUNCTION test_h3_fail_audit()"#,
    )
    .execute(&pool)
    .await
    .unwrap();

    let res_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/risks")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "id": risk_id,
                        "status": "CLOSED"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    // Clean up trigger immediately so later assertions/tests aren't affected.
    let _ = sqlx::query(r#"DROP TRIGGER IF EXISTS test_h3_fail_audit_trg ON "AuditLogEntry""#)
        .execute(&pool)
        .await;
    let _ = sqlx::query(r#"DROP FUNCTION IF EXISTS test_h3_fail_audit()"#)
        .execute(&pool)
        .await;

    assert_eq!(
        res_fail.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "Audit failure must fail the request"
    );
    let risk_status: (String,) = sqlx::query_as(r#"SELECT status::text FROM "Risk" WHERE id = $1"#)
        .bind(&risk_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        risk_status.0, "MITIGATING",
        "Risk update must roll back when audit insert fails"
    );
}
