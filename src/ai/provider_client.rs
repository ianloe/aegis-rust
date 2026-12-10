use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use std::time::Duration;

use crate::{
    config::AppConfig,
    security::{secret_crypto::decrypt_secret, url_guard::validate_safe_outbound_url},
};

pub const AI_PROVIDER_CONFIG_KEY: &str = "AI_INSIGHTS_PROVIDER";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AiProviderType {
    Openai,
    Openrouter,
    Gemini,
    Anthropic,
    CustomOpenai,
}

impl AiProviderType {
    pub fn default_model(&self) -> &'static str {
        match self {
            Self::Openai => "gpt-4o-mini",
            Self::Openrouter => "openai/gpt-4o-mini",
            Self::Gemini => "gemini-2.5-flash",
            Self::Anthropic => "claude-3-5-sonnet-latest",
            Self::CustomOpenai => "llama3.1",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_provider")]
    pub provider: AiProviderType,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_temp")]
    pub temperature: f64,
}

fn default_provider() -> AiProviderType {
    AiProviderType::Openrouter
}

fn default_temp() -> f64 {
    0.2
}

impl Default for AiProviderConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: AiProviderType::Openrouter,
            model: "openai/gpt-4o-mini".to_string(),
            base_url: String::new(),
            api_key: String::new(),
            temperature: 0.2,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MaskedAiProviderConfig {
    pub enabled: bool,
    pub provider: AiProviderType,
    pub model: String,
    pub base_url: String,
    pub has_api_key: bool,
    pub masked_key: String,
    pub temperature: f64,
}

pub fn mask_api_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.len() <= 8 {
        return "****".to_string();
    }
    format!("{}...{}", &trimmed[..4], &trimmed[trimmed.len() - 4..])
}

pub fn mask_ai_config(cfg: &AiProviderConfig) -> MaskedAiProviderConfig {
    let model = if cfg.model.trim().is_empty() {
        cfg.provider.default_model().to_string()
    } else {
        cfg.model.clone()
    };
    MaskedAiProviderConfig {
        enabled: cfg.enabled,
        provider: cfg.provider,
        model,
        base_url: cfg.base_url.clone(),
        has_api_key: !cfg.api_key.trim().is_empty(),
        masked_key: mask_api_key(&cfg.api_key),
        temperature: cfg.temperature,
    }
}

pub async fn get_stored_ai_config(pool: &PgPool, app_cfg: &AppConfig) -> AiProviderConfig {
    let row: Option<(serde_json::Value,)> =
        sqlx::query_as(r#"SELECT "valueJson" FROM "GovernanceConfig" WHERE key = $1"#)
            .bind(AI_PROVIDER_CONFIG_KEY)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();

    let mut cfg: AiProviderConfig = row
        .and_then(|(v,)| serde_json::from_value(v).ok())
        .unwrap_or_default();

    cfg.api_key = decrypt_secret(app_cfg, Some(&cfg.api_key));
    cfg
}

pub fn build_chat_completions_url(provider: AiProviderType, custom_base_url: &str) -> String {
    match provider {
        AiProviderType::Openrouter => "https://openrouter.ai/api/v1/chat/completions".to_string(),
        AiProviderType::Openai => "https://api.openai.com/v1/chat/completions".to_string(),
        _ => {
            let base = custom_base_url.trim().trim_end_matches('/');
            if base.ends_with("/chat/completions") {
                base.to_string()
            } else {
                format!("{base}/chat/completions")
            }
        }
    }
}

pub async fn generate_ai_completion(
    pool: &PgPool,
    app_cfg: &AppConfig,
    system_prompt: &str,
    user_prompt: &str,
    override_cfg: Option<AiProviderConfig>,
) -> Result<(String, AiProviderType, String), String> {
    let is_override = override_cfg.is_some();
    let cfg = match override_cfg {
        Some(c) => c,
        None => get_stored_ai_config(pool, app_cfg).await,
    };

    if !is_override && !cfg.enabled {
        return Err(
            "AI Insights are disabled. Enable and configure an AI provider in Admin Config."
                .to_string(),
        );
    }
    if cfg.api_key.trim().is_empty() && cfg.provider != AiProviderType::CustomOpenai {
        return Err(format!("API key is not configured for {:?}.", cfg.provider));
    }

    let model = if cfg.model.trim().is_empty() {
        cfg.provider.default_model().to_string()
    } else {
        cfg.model.trim().to_string()
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;

    match cfg.provider {
        AiProviderType::Gemini => {
            let enc_model =
                url::form_urlencoded::byte_serialize(model.as_bytes()).collect::<String>();
            let url = format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{enc_model}:generateContent"
            );
            let res = client
                .post(&url)
                .header("x-goog-api-key", cfg.api_key.trim())
                .json(&json!({
                    "systemInstruction": { "parts": [{ "text": system_prompt }] },
                    "contents": [{ "role": "user", "parts": [{ "text": user_prompt }] }],
                    "generationConfig": { "temperature": cfg.temperature }
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let status = res.status();
            let body: serde_json::Value = res.json().await.map_err(|e| e.to_string())?;
            if !status.is_success() {
                let err_msg = body
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("Gemini API returned HTTP {status}"));
                return Err(err_msg);
            }
            let text = body
                .get("candidates")
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
                .and_then(|c| c.get("content"))
                .and_then(|c| c.get("parts"))
                .and_then(|p| p.as_array())
                .map(|parts| {
                    parts
                        .iter()
                        .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                        .collect::<Vec<_>>()
                        .join("")
                })
                .unwrap_or_default();
            if text.trim().is_empty() {
                return Err("Gemini returned an empty response.".to_string());
            }
            Ok((text.trim().to_string(), cfg.provider, model))
        }
        AiProviderType::Anthropic => {
            let res = client
                .post("https://api.anthropic.com/v1/messages")
                .header("x-api-key", cfg.api_key.trim())
                .header("anthropic-version", "2023-06-01")
                .json(&json!({
                    "model": model,
                    "max_tokens": 1024,
                    "temperature": cfg.temperature,
                    "system": system_prompt,
                    "messages": [{ "role": "user", "content": user_prompt }]
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let status = res.status();
            let body: serde_json::Value = res.json().await.map_err(|e| e.to_string())?;
            if !status.is_success() {
                let err_msg = body
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("Anthropic API returned HTTP {status}"));
                return Err(err_msg);
            }
            let text = body
                .get("content")
                .and_then(|c| c.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter(|c| c.get("type").and_then(|t| t.as_str()) == Some("text"))
                        .filter_map(|c| c.get("text").and_then(|t| t.as_str()))
                        .collect::<Vec<_>>()
                        .join("")
                })
                .unwrap_or_default();
            if text.trim().is_empty() {
                return Err("Anthropic returned an empty response.".to_string());
            }
            Ok((text.trim().to_string(), cfg.provider, model))
        }
        _ => {
            if cfg.provider == AiProviderType::CustomOpenai {
                if cfg.base_url.trim().is_empty() {
                    return Err(
                        "Base URL is required for Custom OpenAI-Compatible providers.".to_string(),
                    );
                }
                validate_safe_outbound_url(&cfg.base_url, true).await?;
            }
            let url = build_chat_completions_url(cfg.provider, &cfg.base_url);
            let mut req = client.post(&url).json(&json!({
                "model": model,
                "temperature": cfg.temperature,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            }));
            if !cfg.api_key.trim().is_empty() {
                req = req.header("Authorization", format!("Bearer {}", cfg.api_key.trim()));
            }
            if cfg.provider == AiProviderType::Openrouter {
                req = req
                    .header("HTTP-Referer", "https://github.com/ianloe/aegis-rust")
                    .header("X-Title", "Aegis AI Governance Platform");
            }
            let res = req.send().await.map_err(|e| e.to_string())?;
            let status = res.status();
            let body: serde_json::Value = res.json().await.map_err(|e| e.to_string())?;
            if !status.is_success() {
                let err_msg = body
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("{:?} API returned HTTP {status}", cfg.provider));
                return Err(err_msg);
            }
            let text = body
                .get("choices")
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
                .and_then(|c| c.get("message"))
                .and_then(|m| m.get("content"))
                .and_then(|t| t.as_str())
                .unwrap_or("");
            if text.trim().is_empty() {
                return Err(format!("{:?} returned an empty response.", cfg.provider));
            }
            Ok((text.trim().to_string(), cfg.provider, model))
        }
    }
}
