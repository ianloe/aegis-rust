use aegis_rust::{
    auth::{
        password::hash_password,
        rate_limit::RateLimiter,
        session::SessionUser,
        session::{encode_session_with_sid, session_cookie_name},
    },
    config::AppConfig,
    db::seed::seed_reference_config,
    models::RoleCode,
    routes::build_router,
    state::AppState,
};
use axum::Router;
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::sync::Arc;

pub async fn setup_test_app() -> Option<(Router, PgPool, AppConfig)> {
    let _ = dotenvy::dotenv();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .ok()?;

    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await
        .ok()?;

    sqlx::migrate!("./migrations").run(&pool).await.ok()?;
    let mut cfg = AppConfig::from_env().ok()?;
    cfg.session_secret = "test_session_secret_at_least_32_characters_long_12345".to_string();
    cfg.encryption_key = "test_encryption_key_at_least_32_characters_long_67890".to_string();
    cfg.allow_insecure_http = true;
    seed_reference_config(&pool, &cfg).await.ok()?;

    let state = AppState {
        pool: pool.clone(),
        config: cfg.clone(),
        rate_limiter: Arc::new(RateLimiter::new()),
    };
    let router = build_router(state);
    Some((router, pool, cfg))
}

#[allow(dead_code)]
pub async fn create_test_user(
    pool: &PgPool,
    cfg: &AppConfig,
    email: &str,
    password: &str,
    role: RoleCode,
    bu_id: Option<&str>,
) -> (String, String) {
    let role_row: (String,) = sqlx::query_as(r#"SELECT id FROM "Role" WHERE code::text = $1"#)
        .bind(role.as_str())
        .fetch_one(pool)
        .await
        .expect("role exists");

    let user_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "User" (id, email, name, "passwordHash", "roleId", "businessUnitId", "isActive", "sessionVersion", "createdAt", "updatedAt")
        VALUES ($1, $2, $3, $4, $5, $6, true, 1, NOW(), NOW())
        ON CONFLICT (email) DO UPDATE SET
          "passwordHash" = EXCLUDED."passwordHash",
          "roleId" = EXCLUDED."roleId",
          "businessUnitId" = EXCLUDED."businessUnitId",
          "isActive" = true,
          "mfaEnabled" = false,
          "mfaSecret" = NULL,
          "lastTotpStep" = NULL
        "#,
    )
    .bind(&user_id)
    .bind(email)
    .bind(email)
    .bind(hash_password(password))
    .bind(&role_row.0)
    .bind(bu_id)
    .execute(pool)
    .await
    .expect("insert test user");

    let actual: (String, i32) =
        sqlx::query_as(r#"SELECT id, "sessionVersion" FROM "User" WHERE email = $1"#)
            .bind(email)
            .fetch_one(pool)
            .await
            .unwrap();

    let sid = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "Session" (id, "userId", "createdAt", "lastSeenAt", "expiresAt")
        VALUES ($1, $2, NOW(), NOW(), NOW() + INTERVAL '12 hours')
        "#,
    )
    .bind(&sid)
    .bind(&actual.0)
    .execute(pool)
    .await
    .expect("insert test session");

    let cookie = encode_session_with_sid(
        cfg,
        &SessionUser {
            id: actual.0.clone(),
            email: email.to_string(),
            name: email.to_string(),
            role,
            business_unit_id: bu_id.map(ToString::to_string),
            session_version: actual.1,
            must_change_password: false,
        },
        &sid,
    );
    let cookie_name = session_cookie_name(cfg);
    (actual.0, format!("{cookie_name}={cookie}"))
}
