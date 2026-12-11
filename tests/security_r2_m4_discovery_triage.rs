mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_r2_m4_shadow_ai_triage_requires_governance_or_admin() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let (_owner_id, owner_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("owner-m4-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::AssetOwner,
        None,
    )
    .await;
    let (_gov_id, gov_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("gov-m4-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::GovernanceOffice,
        None,
    )
    .await;

    let cand_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "ShadowAiCandidate"
          (id, domain, "providerName", "businessUnit", category, status, "firstSeenAt", "lastSeenAt", "createdAt", "updatedAt")
        VALUES ($1, $2, 'Unknown AI', 'Finance', 'GENAI', 'DETECTED', NOW(), NOW(), NOW(), NOW())
        "#,
    )
    .bind(&cand_id)
    .bind(format!("shadow-{}.example.com", &suffix[..8]))
    .execute(&pool)
    .await
    .unwrap();

    // Asset Owner cannot triage Shadow AI -> 403 Forbidden.
    let res_owner = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/discovery")
                .header(header::COOKIE, &owner_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "id": cand_id,
                        "status": "SANCTIONED",
                        "notes": "Self triage",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_owner.status(), StatusCode::FORBIDDEN);

    // Governance Office can triage Shadow AI -> 200 OK.
    let res_gov = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/discovery")
                .header(header::COOKIE, &gov_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "id": cand_id,
                        "status": "SANCTIONED",
                        "notes": "Reviewed by governance",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_gov.status(), StatusCode::OK);
}
