use std::env;

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub database_url: String,
    pub bind_addr: String,
    pub session_secret: String,
    pub encryption_key: String,
    pub encryption_key_previous: Vec<String>,
    pub audit_checkpoint_at: Option<String>,
    pub app_origin: String,
    pub webauthn_rp_id: String,
    pub trust_proxy: bool,
    pub allow_insecure_http: bool,
    pub allow_local_webhooks: bool,
    pub seed_demo_data: bool,
    pub initial_admin_email: String,
    pub initial_admin_password: Option<String>,
    pub upload_dir: String,
    pub is_production: bool,
    pub sso_enabled: bool,
    pub sso_provider_name: String,
    pub sso_issuer_url: Option<String>,
    pub sso_client_id: Option<String>,
    pub sso_client_secret: Option<String>,
}

impl AppConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let is_production = env::var("RUST_ENV")
            .or_else(|_| env::var("NODE_ENV"))
            .map(|v| v == "production")
            .unwrap_or(false);

        let database_url = env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://aegisx:aegisx@localhost:5432/aegisx_governance".to_string()
        });

        let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| {
            let port = env::var("PORT").unwrap_or_else(|_| "3000".to_string());
            format!("0.0.0.0:{port}")
        });

        let session_secret = env::var("SESSION_SECRET").unwrap_or_default();
        let resolved_session_secret =
            if session_secret.len() >= 32 && !session_secret.contains("CHANGE_ME") {
                session_secret
            } else if is_production {
                anyhow::bail!(
                    "SESSION_SECRET must be configured with at least 32 characters in production."
                );
            } else {
                "dev-only-insecure-session-secret-do-not-use-in-prod".to_string()
            };

        let enc_key_raw = env::var("ENCRYPTION_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        let resolved_enc_key = if !enc_key_raw.is_empty() {
            if is_production && (enc_key_raw.len() < 32 || enc_key_raw.contains("CHANGE_ME")) {
                anyhow::bail!(
                    "ENCRYPTION_KEY must be at least 32 characters and not a placeholder in production."
                );
            }
            enc_key_raw
        } else {
            resolved_session_secret.clone()
        };

        let encryption_key_previous = env::var("ENCRYPTION_KEY_PREVIOUS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(Self {
            database_url,
            bind_addr,
            session_secret: resolved_session_secret,
            encryption_key: resolved_enc_key,
            encryption_key_previous,
            audit_checkpoint_at: env::var("AUDIT_CHECKPOINT_AT")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            app_origin: env::var("APP_ORIGIN")
                .unwrap_or_else(|_| "http://localhost:3000".to_string()),
            webauthn_rp_id: env::var("WEBAUTHN_RP_ID").unwrap_or_else(|_| "localhost".to_string()),
            trust_proxy: env::var("TRUST_PROXY")
                .map(|v| v == "true")
                .unwrap_or(false),
            allow_insecure_http: env::var("ALLOW_INSECURE_HTTP")
                .map(|v| v == "true")
                .unwrap_or(false),
            allow_local_webhooks: env::var("ALLOW_LOCAL_WEBHOOKS")
                .map(|v| v == "true")
                .unwrap_or(false),
            seed_demo_data: env::var("SEED_DEMO_DATA")
                .map(|v| v == "true")
                .unwrap_or(false),
            initial_admin_email: env::var("INITIAL_ADMIN_EMAIL")
                .unwrap_or_else(|_| "admin@example.org".to_string()),
            initial_admin_password: env::var("INITIAL_ADMIN_PASSWORD")
                .ok()
                .filter(|s| !s.is_empty()),
            upload_dir: env::var("UPLOAD_DIR").unwrap_or_else(|_| "./uploads".to_string()),
            is_production,
            sso_enabled: env::var("SSO_ENABLED")
                .map(|v| v == "true")
                .unwrap_or(false),
            sso_provider_name: env::var("SSO_PROVIDER_NAME")
                .unwrap_or_else(|_| "Enterprise SSO (OIDC)".to_string()),
            sso_issuer_url: env::var("SSO_ISSUER_URL")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            sso_client_id: env::var("SSO_CLIENT_ID")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            sso_client_secret: env::var("SSO_CLIENT_SECRET")
                .ok()
                .filter(|s| !s.trim().is_empty()),
        })
    }
}
