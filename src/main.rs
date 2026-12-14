use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use aegis_rust::{
    auth::rate_limit::RateLimiter, config::AppConfig, db::seed::seed_reference_config,
    routes::build_router, state::AppState,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "aegis_rust=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = AppConfig::from_env()?;
    let args: Vec<String> = std::env::args().collect();

    if args.get(1).map(String::as_str) == Some("reencrypt-secrets") {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(&config.database_url)
            .await?;
        let count =
            aegis_rust::security::secret_crypto::reencrypt_all_secrets(&pool, &config).await?;
        tracing::info!(reencrypted = count, "Completed secret re-encryption");
        return Ok(());
    }

    if args.get(1).map(String::as_str) == Some("seed-demo") {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(&config.database_url)
            .await?;
        aegis_rust::db::demo_seed::seed_demo_data(&pool).await?;
        tracing::info!("Completed demo data seeding");
        return Ok(());
    }

    tracing::info!(bind_addr = %config.bind_addr, "Starting Aegis AI Governance Platform (Rust)");

    if let Some(ref mig_url) = config.migration_database_url {
        let mig_pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(mig_url)
            .await?;
        sqlx::migrate!("./migrations").run(&mig_pool).await?;
        mig_pool.close().await;
    }

    let pool = PgPoolOptions::new()
        .max_connections(20)
        .connect(&config.database_url)
        .await?;

    if config.is_production {
        aegis_rust::db::ensure_non_superuser_db_role(&pool).await?;
    }

    if config.migration_database_url.is_none() {
        sqlx::migrate!("./migrations").run(&pool).await?;
    }
    seed_reference_config(&pool, &config).await?;
    if config.seed_demo_data {
        aegis_rust::db::demo_seed::seed_demo_data(&pool).await?;
    }

    let rate_limiter = Arc::new(RateLimiter::new());
    let feature_rate_limiter = Arc::new(RateLimiter::new());
    let purge_limiter = rate_limiter.clone();
    let purge_feature_limiter = feature_rate_limiter.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            purge_limiter.purge_expired();
            purge_feature_limiter.purge_expired();
        }
    });

    let state = AppState {
        pool,
        config: config.clone(),
        rate_limiter,
        feature_rate_limiter,
    };

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    tracing::info!("Listening on http://{}", config.bind_addr);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;

    Ok(())
}
