mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_passkey_registration_login_challenges_and_ownership() {
    let Some((app, pool, cfg)) = common::setup_test_app().await else {
        return;
    };

    let suffix = uuid::Uuid::new_v4().to_string();
    let (user_a_id, cookie_a) = common::create_test_user(
        &pool,
        &cfg,
        &format!("pk-a-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Executive,
        None,
    )
    .await;
    let (_user_b_id, cookie_b) = common::create_test_user(
        &pool,
        &cfg,
        &format!("pk-b-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Executive,
        None,
    )
    .await;

    // 1. Authenticated user A requests passkey registration options.
    let res_opt = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/passkey/options")
                .header(header::COOKIE, &cookie_a)
                .header(header::ORIGIN, &cfg.app_origin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_opt.status(), StatusCode::OK);
    let opt_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_opt.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let reg_challenge = opt_json["challengeToken"].as_str().unwrap().to_string();
    assert!(opt_json["publicKey"]["challenge"].as_str().is_some());

    // Challenge is stored in AuthChallenge bound to user A.
    let ch_count: (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "AuthChallenge" WHERE challenge = $1 AND "userId" = $2 AND type = 'WEBAUTHN_REG'"#,
    )
    .bind(&reg_challenge)
    .bind(&user_a_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ch_count.0, 1);

    // 2. User B cannot use User A's registration challenge.
    let res_wrong_user = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/passkey/verify")
                .header(header::COOKIE, &cookie_b)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "challengeToken": reg_challenge,
                        "credential": {
                            "id": "Y3JlZA",
                            "rawId": "Y3JlZA",
                            "type": "public-key",
                            "response": {
                                "attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YViYSZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NFAAAAAK3OAAI1vMYKZIsLJfHwVQMAIERjcmVk",
                                "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0"
                            }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_wrong_user.status(), StatusCode::UNAUTHORIZED);

    // 3. Unauthenticated passkey login options returns 400 when no passkeys are registered yet.
    let res_login_opt = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/passkey/login/options")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_login_opt.status(), StatusCode::BAD_REQUEST);

    // 4. Ownership check on DELETE /api/auth/passkey.
    let cred_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "WebAuthnCredential" (id, "userId", "credentialId", "publicKeySpki", "deviceName", "createdAt")
        VALUES ($1, $2, $3, 'WEBAUTHN_JSON', 'Test Key', NOW())
        "#,
    )
    .bind(&cred_id)
    .bind(&user_a_id)
    .bind(format!("cred-{suffix}"))
    .execute(&pool)
    .await
    .unwrap();

    let res_del_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/auth/passkey?id={cred_id}"))
                .header(header::COOKIE, &cookie_b)
                .header(header::ORIGIN, &cfg.app_origin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_del_b.status(), StatusCode::NOT_FOUND);

    let res_del_a = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/auth/passkey?id={cred_id}"))
                .header(header::COOKIE, &cookie_a)
                .header(header::ORIGIN, &cfg.app_origin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_del_a.status(), StatusCode::OK);
}
