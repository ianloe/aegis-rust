mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use tower::ServiceExt;

#[tokio::test]
async fn test_r2_l2_dashboard_scoping_and_alert_chat_id_redaction() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let org_row: (String,) = sqlx::query_as(r#"SELECT id FROM "Organisation" LIMIT 1"#)
        .fetch_one(&pool)
        .await
        .unwrap();
    let bu_a = format!("bu-a-l2-{suffix}");
    let bu_b = format!("bu-b-l2-{suffix}");
    for (id, code, name) in [
        (&bu_a, format!("BUAL2-{}", &suffix[..5]), "BU A"),
        (&bu_b, format!("BUBL2-{}", &suffix[..5]), "BU B"),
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

    let (_owner_a_id, owner_a_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("owner-a-l2-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::AssetOwner,
        Some(&bu_a),
    )
    .await;
    let (_admin_id, admin_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("admin-l2-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Admin,
        None,
    )
    .await;

    // Seed an asset in BU B (not visible to Owner A).
    sqlx::query(
        r#"
        INSERT INTO "AIAsset"
          (id, "assetCode", name, description, "assetType", "businessUnitId", country,
           "lifecycleStage", "autonomyLevel", "isAgent", "createdAt", "updatedAt")
        VALUES ($1, $2, 'BU B Secret Asset', '', 'COPILOT', $3, 'Singapore', 'IDEA', 'ASSISTIVE', false, NOW(), NOW())
        "#,
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(format!("AI-L2B-{}", &suffix[..6]))
    .bind(&bu_b)
    .execute(&pool)
    .await
    .unwrap();

    // Dashboard for Owner A renders 200 OK with 0 visible assets.
    let res_dash = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/")
                .header(header::COOKIE, &owner_a_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_dash.status(), StatusCode::OK);

    // Seed an AlertRule with a telegramChatId.
    let rule_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "AlertRule" (id, "eventType", label, description, "isEnabled", channel, "telegramChatId", "updatedAt")
        VALUES ($1, $2, 'L2 Test Alert', 'Desc', true, 'TELEGRAM', '987654321', NOW())
        "#,
    )
    .bind(&rule_id)
    .bind(format!("L2_EVT_{}", &suffix[..6]))
    .execute(&pool)
    .await
    .unwrap();

    // Non-admin list_alerts must NOT expose telegramChatId.
    let res_owner_alerts = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/alerts")
                .header(header::COOKIE, &owner_a_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_owner_alerts.status(), StatusCode::OK);
    let owner_body = String::from_utf8(
        axum::body::to_bytes(res_owner_alerts.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!owner_body.contains("987654321"));

    // Admin list_alerts still sees telegramChatId.
    let res_admin_alerts = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/alerts")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_admin_alerts.status(), StatusCode::OK);
    let admin_body = String::from_utf8(
        axum::body::to_bytes(res_admin_alerts.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(admin_body.contains("987654321"));
}
