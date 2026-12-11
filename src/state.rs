use sqlx::PgPool;
use std::sync::Arc;

use crate::{auth::rate_limit::RateLimiter, config::AppConfig};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: AppConfig,
    pub rate_limiter: Arc<RateLimiter>,
    pub feature_rate_limiter: Arc<RateLimiter>,
}
