use chrono::Utc;
use serde::Deserialize;
use sqlx::PgPool;

use crate::{
    auth::{
        mfa::verify_totp_code_with_step, password::verify_password, rate_limit::RateLimiter,
        session::SessionUser,
    },
    config::AppConfig,
    error::{AppError, AppResult},
    security::secret_crypto::decrypt_secret,
};

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepUpBody {
    pub current_password: Option<String>,
    pub code: Option<String>,
}

/// Verifies step-up credentials (`currentPassword` and, when MFA is enabled,
/// a current TOTP `code` with replay protection and per-user rate limiting).
pub async fn require_step_up(
    pool: &PgPool,
    cfg: &AppConfig,
    rate_limiter: &RateLimiter,
    session: &SessionUser,
    current_password: Option<&str>,
    totp_code: Option<&str>,
) -> AppResult<()> {
    let pw_rate = rate_limiter.peek(&format!("stepup-pw:{}", session.id), 5);
    if !pw_rate.allowed {
        return Err(AppError::RateLimited {
            message: format!(
                "Too many incorrect password attempts. Try again in {}s.",
                pw_rate.retry_after_seconds
            ),
            retry_after_seconds: pw_rate.retry_after_seconds,
        });
    }

    let row: (String, bool, Option<String>, Option<i32>) = sqlx::query_as(
        r#"SELECT "passwordHash", "mfaEnabled", "mfaSecret", "lastTotpStep" FROM "User" WHERE id = $1"#,
    )
    .bind(&session.id)
    .fetch_one(pool)
    .await?;

    let pw = current_password.unwrap_or("");
    if pw.is_empty() || !verify_password(pw, &row.0) {
        rate_limiter.check(&format!("stepup-pw:{}", session.id), 5, 15 * 60 * 1000);
        return Err(AppError::Unauthorized(
            "Current password is incorrect.".to_string(),
        ));
    }

    if row.1 {
        let totp_rate = rate_limiter.check(&format!("totp-user:{}", session.id), 5, 5 * 60 * 1000);
        if !totp_rate.allowed {
            return Err(AppError::RateLimited {
                message: format!(
                    "Too many MFA attempts. Try again in {}s.",
                    totp_rate.retry_after_seconds
                ),
                retry_after_seconds: totp_rate.retry_after_seconds,
            });
        }

        let code = totp_code.unwrap_or("").trim();
        if code.is_empty() {
            return Err(AppError::Unauthorized(
                "A current 6-digit authenticator code is required.".to_string(),
            ));
        }

        let secret = decrypt_secret(cfg, row.2.as_deref());
        let check = verify_totp_code_with_step(
            &secret,
            code,
            1,
            Utc::now().timestamp_millis(),
            row.3.map(i64::from),
        );
        let Some(step) = check.step.filter(|_| check.valid) else {
            return Err(AppError::Unauthorized(
                "Invalid or already-used 6-digit authenticator code.".to_string(),
            ));
        };

        sqlx::query(r#"UPDATE "User" SET "lastTotpStep" = $1, "updatedAt" = NOW() WHERE id = $2"#)
            .bind(step as i32)
            .bind(&session.id)
            .execute(pool)
            .await?;
    }

    Ok(())
}
