use chrono::Utc;
use serde_json::json;
use sqlx::PgPool;
use std::time::Duration;

use crate::{
    config::AppConfig,
    models::AlertChannel,
    security::{
        secret_crypto::decrypt_secret,
        url_guard::{build_pinned_http_client, validate_safe_outbound_url},
    },
};

#[derive(Debug, Clone)]
pub struct DispatchAlertInput {
    pub event_type: String,
    pub title: String,
    pub message: String,
    pub severity: String,
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
}

pub async fn dispatch_alert(
    pool: &PgPool,
    cfg: &AppConfig,
    input: DispatchAlertInput,
) -> Result<Option<String>, sqlx::Error> {
    let rule: Option<(bool, String, Option<String>, Option<String>)> = sqlx::query_as(
        r#"
        SELECT "isEnabled", channel::text, "webhookUrl", "telegramChatId"
        FROM "AlertRule"
        WHERE "eventType" = $1
        "#,
    )
    .bind(&input.event_type)
    .fetch_optional(pool)
    .await?;

    if let Some((is_enabled, _, _, _)) = &rule
        && !is_enabled
    {
        return Ok(None);
    }

    let channel = rule
        .as_ref()
        .and_then(|r| AlertChannel::from_str_opt(&r.1))
        .unwrap_or(AlertChannel::InApp);

    let webhook_raw = rule.as_ref().and_then(|r| r.2.as_deref());
    let decrypted_webhook = decrypt_secret(cfg, webhook_raw);
    let telegram_chat_id = rule.as_ref().and_then(|r| r.3.as_deref());

    let mut delivered = true;

    if channel == AlertChannel::Webhook && !decrypted_webhook.is_empty() {
        match validate_safe_outbound_url(&decrypted_webhook, cfg.allow_private_outbound).await {
            Err(_) => {
                delivered = false;
            }
            Ok((parsed_url, vetted_addrs)) => {
                let client =
                    build_pinned_http_client(Duration::from_secs(8), &parsed_url, &vetted_addrs);
                delivered = match client {
                    Ok(c) => c
                        .post(parsed_url)
                        .json(&json!({
                            "text": format!("[Aegis {}] {}: {}", input.severity, input.title, input.message),
                            "title": input.title,
                            "message": input.message,
                            "severity": input.severity,
                            "eventType": input.event_type,
                            "entityType": input.entity_type,
                            "entityId": input.entity_id,
                            "timestamp": Utc::now().to_rfc3339(),
                        }))
                        .send()
                        .await
                        .map(|r| r.status().is_success())
                        .unwrap_or(false),
                    Err(_) => false,
                };
            }
        }
    } else if channel == AlertChannel::Telegram
        && !decrypted_webhook.is_empty()
        && telegram_chat_id.is_some_and(|s| !s.trim().is_empty())
    {
        let bot_token = decrypted_webhook.trim();
        let chat_id = telegram_chat_id.unwrap().trim();
        let url = format!(
            "https://api.telegram.org/bot{}/sendMessage",
            url::form_urlencoded::byte_serialize(bot_token.as_bytes()).collect::<String>()
        );
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .build();
        delivered = match client {
            Ok(c) => match c
                .post(&url)
                .json(&json!({
                    "chat_id": chat_id,
                    "text": format!("[Aegis {}] {}\n\n{}", input.severity, input.title, input.message),
                }))
                .send()
                .await
            {
                Ok(r) => r.status().is_success(),
                Err(err) => {
                    tracing::warn!(
                        url = "https://api.telegram.org/bot****/sendMessage",
                        is_timeout = err.is_timeout(),
                        is_connect = err.is_connect(),
                        "Telegram alert delivery failed"
                    );
                    false
                }
            },
            Err(_) => false,
        };
    }

    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "AlertDelivery"
          (id, "eventType", title, message, severity, "entityType", "entityId", channel, delivered, "isRead", "createdAt")
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8::"AlertChannel", $9, false, NOW())
        "#,
    )
    .bind(&id)
    .bind(&input.event_type)
    .bind(&input.title)
    .bind(&input.message)
    .bind(&input.severity)
    .bind(&input.entity_type)
    .bind(&input.entity_id)
    .bind(channel.as_str())
    .bind(delivered)
    .execute(pool)
    .await?;

    Ok(Some(id))
}

pub async fn run_governance_digest_alerts(
    pool: &PgPool,
    cfg: &AppConfig,
) -> Result<(i64, i64, i64), sqlx::Error> {
    let overdue_actions: (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "Action" WHERE status::text <> 'DONE' AND "dueDate" < NOW()"#,
    )
    .fetch_one(pool)
    .await?;

    let overdue_appraisals: (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "AaefAppraisal" WHERE "dueDate" < NOW() AND status::text <> 'COMPLETED'"#,
    )
    .fetch_one(pool)
    .await?;

    let open_risks: Vec<(i32, i32)> = sqlx::query_as(
        r#"SELECT "residualLikelihood", "residualImpact" FROM "Risk" WHERE status::text <> 'CLOSED'"#,
    )
    .fetch_all(pool)
    .await?;

    let appetite_row: Option<(serde_json::Value,)> =
        sqlx::query_as(r#"SELECT "valueJson" FROM "GovernanceConfig" WHERE key = 'RISK_APPETITE'"#)
            .fetch_optional(pool)
            .await?;

    let max_acceptable = appetite_row
        .and_then(|(v,)| v.get("maxAcceptableResidualScore").and_then(|x| x.as_i64()))
        .unwrap_or(12) as i32;

    let appetite_breaches = open_risks
        .iter()
        .filter(|(l, i)| l * i > max_acceptable)
        .count() as i64;

    if appetite_breaches > 0 {
        let _ = dispatch_alert(
            pool,
            cfg,
            DispatchAlertInput {
                event_type: "RISK_APPETITE_BREACH".to_string(),
                title: format!("Risk Appetite Breach Alert ({appetite_breaches})"),
                message: format!(
                    "{appetite_breaches} open risk(s) exceed the configured residual risk appetite threshold ({max_acceptable})."
                ),
                severity: "CRITICAL".to_string(),
                entity_type: Some("PORTFOLIO".to_string()),
                entity_id: Some("RISK_APPETITE".to_string()),
            },
        )
        .await;
    }

    if overdue_appraisals.0 > 0 {
        let _ = dispatch_alert(
            pool,
            cfg,
            DispatchAlertInput {
                event_type: "APPRAISAL_OVERDUE".to_string(),
                title: format!("Overdue AAEF Appraisals ({})", overdue_appraisals.0),
                message: format!(
                    "{} agent AAEF appraisal(s) are past their due date and require assessment.",
                    overdue_appraisals.0
                ),
                severity: "WARNING".to_string(),
                entity_type: Some("PORTFOLIO".to_string()),
                entity_id: Some("AAEF_APPRAISAL".to_string()),
            },
        )
        .await;
    }

    if overdue_actions.0 > 0 || (appetite_breaches == 0 && overdue_appraisals.0 == 0) {
        let _ = dispatch_alert(
            pool,
            cfg,
            DispatchAlertInput {
                event_type: "ACTION_OVERDUE".to_string(),
                title: "Aegis Governance Digest".to_string(),
                message: format!(
                    "Portfolio scan: {appetite_breaches} risk appetite breach(es), {} overdue action(s), {} overdue AAEF appraisal(s).",
                    overdue_actions.0, overdue_appraisals.0
                ),
                severity: if appetite_breaches > 0 || overdue_actions.0 > 0 {
                    "WARNING"
                } else {
                    "INFO"
                }
                .to_string(),
                entity_type: Some("PORTFOLIO".to_string()),
                entity_id: Some("DIGEST".to_string()),
            },
        )
        .await;
    }

    Ok((appetite_breaches, overdue_actions.0, overdue_appraisals.0))
}
