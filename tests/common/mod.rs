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
    let require_db = std::env::var("AEGIS_REQUIRE_DB_TESTS")
        .map(|v| v == "true")
        .unwrap_or(false);

    let db_url = match std::env::var("TEST_DATABASE_URL").or_else(|_| std::env::var("DATABASE_URL"))
    {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            if require_db {
                panic!(
                    "AEGIS_REQUIRE_DB_TESTS=true but TEST_DATABASE_URL / DATABASE_URL is not set"
                );
            }
            return None;
        }
    };

    let admin_pool = match PgPoolOptions::new()
        .max_connections(2)
        .connect(&db_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            if require_db {
                panic!("Failed to connect to test PostgreSQL: {e}");
            }
            return None;
        }
    };

    let schema_name = format!("test_{}", uuid::Uuid::new_v4().simple());
    if let Err(e) = sqlx::query(&format!(r#"CREATE SCHEMA IF NOT EXISTS "{schema_name}""#))
        .execute(&admin_pool)
        .await
    {
        if require_db {
            panic!("Failed to create isolated test schema {schema_name}: {e}");
        }
        return None;
    }
    admin_pool.close().await;

    let schema_for_hook = schema_name.clone();
    let pool = match PgPoolOptions::new()
        .max_connections(5)
        .after_connect(move |conn, _meta| {
            let s = schema_for_hook.clone();
            Box::pin(async move {
                sqlx::Executor::execute(conn, format!(r#"SET search_path TO "{s}""#).as_str())
                    .await?;
                Ok(())
            })
        })
        .connect(&db_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            if require_db {
                panic!("Failed to connect isolated test pool: {e}");
            }
            return None;
        }
    };

    if let Err(e) = sqlx::migrate!("./migrations").run(&pool).await {
        if require_db {
            panic!("Failed to run migrations in {schema_name}: {e}");
        }
        return None;
    }
    let mut cfg = match AppConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            if require_db {
                panic!("AppConfig::from_env failed in test setup: {e}");
            }
            return None;
        }
    };
    cfg.session_secret = "test_session_secret_at_least_32_characters_long_12345".to_string();
    cfg.encryption_key = "test_encryption_key_at_least_32_characters_long_67890".to_string();
    cfg.allow_insecure_http = true;
    if let Err(e) = seed_reference_config(&pool, &cfg).await {
        if require_db {
            panic!("seed_reference_config failed in {schema_name}: {e}");
        }
        return None;
    }

    let state = AppState {
        pool: pool.clone(),
        config: cfg.clone(),
        rate_limiter: Arc::new(RateLimiter::new()),
        feature_rate_limiter: Arc::new(RateLimiter::new()),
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
            sid: sid.clone(),
        },
        &sid,
    );
    let cookie_name = session_cookie_name(cfg);
    (actual.0, format!("{cookie_name}={cookie}"))
}
