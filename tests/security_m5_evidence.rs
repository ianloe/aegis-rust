mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use tower::ServiceExt;

fn build_multipart_body(
    boundary: &str,
    fields: &[(&str, &str)],
    file: Option<(&str, &str, &[u8])>,
) -> Vec<u8> {
    let mut body = Vec::new();
    for (k, v) in fields {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes(),
        );
    }
    if let Some((fname, ct, bytes)) = file {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"file\"; filename=\"{fname}\"\r\nContent-Type: {ct}\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    body
}

#[tokio::test]
async fn test_m5_evidence_upload_sniffing_disposition_and_link_validation() {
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
        &format!("m5-admin-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Admin,
        Some(&bu_id.0),
    )
    .await;

    let asset_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "AIAsset" (id, "assetCode", name, description, "assetType", "businessUnitId", country, "ownerId", "createdAt", "updatedAt")
        VALUES ($1, $2, 'M5 Asset', 'Desc', 'COPILOT', $3, 'SG', $4, NOW(), NOW())
        "#,
    )
    .bind(&asset_id)
    .bind(format!("M5-AST-{}", &suffix[..8]))
    .bind(&bu_id.0)
    .bind(&admin_id)
    .execute(&pool)
    .await
    .unwrap();

    let boundary = "----AegisM5Boundary";

    // 1. HTML upload must be rejected with 415 Unsupported Media Type.
    let html_body = build_multipart_body(
        boundary,
        &[
            ("title", "Evil HTML"),
            ("entityType", "AI_ASSET"),
            ("entityId", &asset_id),
        ],
        Some(("evil.html", "text/html", b"<script>alert(1)</script>")),
    );
    let res_html = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/evidence")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(html_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_html.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 2. javascript: LINK URL must be rejected with 400.
    let link_body = build_multipart_body(
        boundary,
        &[
            ("title", "Bad Link"),
            ("entityType", "AI_ASSET"),
            ("entityId", &asset_id),
            ("url", "javascript:alert(1)"),
        ],
        None,
    );
    let res_link = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/evidence")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(link_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_link.status(), StatusCode::BAD_REQUEST);

    // 3. Valid PNG with dangerous filename characters produces safe RFC 6266 Content-Disposition.
    let png_bytes: &[u8] = &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00];
    let png_body = build_multipart_body(
        boundary,
        &[
            ("title", "Safe PNG"),
            ("entityType", "AI_ASSET"),
            ("entityId", &asset_id),
        ],
        Some(("report\"; x=.png", "text/html", png_bytes)),
    );
    let res_png = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/evidence")
                .header(header::COOKIE, &admin_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(png_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_png.status(), StatusCode::CREATED);
    let created_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_png.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let ev_id = created_json["id"].as_str().unwrap();

    let res_dl = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/evidence/{ev_id}/download"))
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_dl.status(), StatusCode::OK);
    let disp = res_dl
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        disp.starts_with("attachment; filename=\"") && disp.contains("filename*=UTF-8''"),
        "Content-Disposition must use RFC 6266 encoding: {disp}"
    );
    assert!(
        !disp.contains("\"; x="),
        "Unescaped quote/semicolon in Content-Disposition: {disp}"
    );
}
