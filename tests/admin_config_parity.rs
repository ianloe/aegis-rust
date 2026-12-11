mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_admin_bu_update_delete_asset_types_and_frame_aaef_rules() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let (_admin_id, admin_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("admin-cfg-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Admin,
        None,
    )
    .await;

    // 1. Create, update, and delete a Business Unit.
    let bu_code = format!("BU-{}", suffix[..6].to_uppercase());
    let res_create_bu = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/business-units")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "code": bu_code,
                        "name": "Initial BU Name",
                        "country": "Singapore",
                        "headName": "Alice"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_create_bu.status(), StatusCode::CREATED);
    let created_bu: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_create_bu.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let bu_id = created_bu["id"].as_str().unwrap().to_string();

    // Update BU.
    let updated_code = format!("BU2-{}", suffix[..5].to_uppercase());
    let res_patch_bu = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/business-units")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "id": bu_id,
                        "code": updated_code,
                        "name": "Updated BU Name",
                        "country": "Malaysia",
                        "headName": "Bob"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_patch_bu.status(), StatusCode::OK);

    // Delete BU.
    let res_del_bu = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/admin/business-units?id={bu_id}"))
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_del_bu.status(), StatusCode::OK);

    // 2. Asset Types CRUD.
    let res_at_post = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/asset-types")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "code": "VOICE_AGENT", "label": "Voice Agent" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_at_post.status(), StatusCode::CREATED);

    let res_at_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/asset-types")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "code": "VOICE_AGENT", "label": "Voice AI Agent" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_at_patch.status(), StatusCode::OK);

    let res_at_del = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/admin/asset-types?code=VOICE_AGENT")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_at_del.status(), StatusCode::OK);

    // 3. Edit FRAME criterion and AAEF profile via PATCH /api/admin/config.
    let res_cfg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/admin/config")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_cfg.status(), StatusCode::OK);
    let cfg_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_cfg.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let crit = &cfg_json["criteria"][0];
    let prof = &cfg_json["profiles"][0];

    let res_crit = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/config")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "type": "FRAME_CRITERION",
                        "id": crit["id"],
                        "title": "Updated Criterion Title",
                        "description": "Updated description",
                        "rubricJson": crit["rubricJson"],
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_crit.status(), StatusCode::OK);

    let res_prof = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/config")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "type": "PERFORMANCE_PROFILE",
                        "id": prof["id"],
                        "governanceConsequence": "Updated governance consequence",
                        "requiredAction": "Updated required action",
                        "ruleConfigJson": prof["ruleConfigJson"],
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_prof.status(), StatusCode::OK);
}
