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

    // 1. R2-H1: Requesting passkey registration options without step-up password must fail with 401.
    let res_no_pw = app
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
    assert_eq!(res_no_pw.status(), StatusCode::UNAUTHORIZED);

    // 2. R2-H1: TOTP-enabled user providing password without TOTP code must fail with 401.
    let (mfa_user_id, mfa_cookie) = common::create_test_user(
        &pool,
        &cfg,
        &format!("pk-mfa-{suffix}@example.com"),
        "StrongPass123!@#",
        aegis_rust::models::RoleCode::Executive,
        None,
    )
    .await;
    let mfa_secret = aegis_rust::auth::mfa::generate_totp_secret();
    let enc_secret = aegis_rust::security::secret_crypto::encrypt_secret(&cfg, &mfa_secret);
    sqlx::query(r#"UPDATE "User" SET "mfaEnabled" = true, "mfaSecret" = $1 WHERE id = $2"#)
        .bind(&enc_secret)
        .bind(&mfa_user_id)
        .execute(&pool)
        .await
        .unwrap();

    let res_mfa_no_code = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/passkey/options")
                .header(header::COOKIE, &mfa_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "currentPassword": "StrongPass123!@#" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_mfa_no_code.status(), StatusCode::UNAUTHORIZED);

    // Providing both valid password and valid TOTP code succeeds.
    let totp_code = aegis_rust::auth::mfa::generate_totp_code(
        &mfa_secret,
        chrono::Utc::now().timestamp_millis(),
        30,
    );
    let res_mfa_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/passkey/options")
                .header(header::COOKIE, &mfa_cookie)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "currentPassword": "StrongPass123!@#",
                        "code": totp_code,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_mfa_ok.status(), StatusCode::OK);

    // 3. Authenticated user A with valid step-up requests passkey registration options.
    let res_opt = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/passkey/options")
                .header(header::COOKIE, &cookie_a)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "currentPassword": "StrongPass123!@#" }).to_string(),
                ))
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

    // Challenge is stored in AuthChallenge bound to user A and a non-empty sessionId.
    let ch_count: (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "AuthChallenge" WHERE challenge = $1 AND "userId" = $2 AND COALESCE("sessionId", '') <> '' AND type = 'WEBAUTHN_REG'"#,
    )
    .bind(&reg_challenge)
    .bind(&user_a_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ch_count.0, 1);

    // 4. User B cannot use User A's registration challenge.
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

    // 5. Same user A with a DIFFERENT session (different sid) cannot use the challenge.
    let other_sid_cookie = {
        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header(header::ORIGIN, &cfg.app_origin)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "email": format!("pk-a-{suffix}@example.com"),
                            "password": "StrongPass123!@#",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        login_res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    };

    let res_wrong_sid = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/passkey/verify")
                .header(header::COOKIE, &other_sid_cookie)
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
    assert_eq!(res_wrong_sid.status(), StatusCode::UNAUTHORIZED);

    // 6. R2-M6: Unauthenticated passkey login options uses discoverable credentials
    // (empty allowCredentials, 200 OK even for unknown emails / no passkeys, and per-email rate limit).
    let res_login_opt = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/passkey/login/options")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "email": format!("nonexistent-{suffix}@example.com") }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_login_opt.status(), StatusCode::OK);
    let login_opt_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(res_login_opt.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let allow_creds = login_opt_json["publicKey"]["allowCredentials"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        allow_creds.is_empty(),
        "allowCredentials must be empty for discoverable passkey authentication"
    );

    // 7. Ownership and step-up check on DELETE /api/auth/passkey.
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

    // Delete without step-up -> 401.
    let res_del_no_stepup = app
        .clone()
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
    assert_eq!(res_del_no_stepup.status(), StatusCode::UNAUTHORIZED);

    // User B with valid step-up cannot delete User A's passkey -> 404.
    let res_del_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/auth/passkey?id={cred_id}"))
                .header(header::COOKIE, &cookie_b)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "currentPassword": "StrongPass123!@#" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_del_b.status(), StatusCode::NOT_FOUND);

    // User A with valid step-up deletes their own passkey -> 200.
    let res_del_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/auth/passkey?id={cred_id}"))
                .header(header::COOKIE, &cookie_a)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "currentPassword": "StrongPass123!@#" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_del_a.status(), StatusCode::OK);

    // 8. R2-H1: Passkey cap at 10 per user.
    for i in 0..10 {
        sqlx::query(
            r#"
            INSERT INTO "WebAuthnCredential" (id, "userId", "credentialId", "publicKeySpki", "deviceName", "createdAt")
            VALUES ($1, $2, $3, 'WEBAUTHN_JSON', 'Key', NOW())
            "#,
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&user_a_id)
        .bind(format!("cap-cred-{i}-{suffix}"))
        .execute(&pool)
        .await
        .unwrap();
    }
    let res_cap = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/passkey/options")
                .header(header::COOKIE, &cookie_a)
                .header(header::ORIGIN, &cfg.app_origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "currentPassword": "StrongPass123!@#" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_cap.status(), StatusCode::BAD_REQUEST);

    // Clean up cap-test passkeys so we can test registration session revocation.
    sqlx::query(r#"DELETE FROM "WebAuthnCredential" WHERE "userId" = $1"#)
        .bind(&user_a_id)
        .execute(&pool)
        .await
        .unwrap();

    // 9. R2-H1: Registering a passkey revokes all other existing sessions of the user.
    let current_sid =
        aegis_rust::auth::session::decode_session(&cfg, Some(cookie_a.split_once('=').unwrap().1))
            .unwrap()
            .sid;
    let user_a_session = aegis_rust::auth::session::resolve_session_from_token(
        &pool,
        &cfg,
        Some(cookie_a.split_once('=').unwrap().1),
    )
    .await
    .unwrap();
    let _new_cookie = aegis_rust::routes::auth::complete_passkey_registration(
        &pool,
        &cfg,
        &user_a_session,
        &format!("new-cred-{suffix}"),
        json!({}),
        "New Key".to_string(),
    )
    .await
    .unwrap();
    assert_ne!(current_sid, "");
    let res_other_me = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/auth/me")
                .header(header::COOKIE, &other_sid_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_other_me.status(), StatusCode::UNAUTHORIZED);
}
