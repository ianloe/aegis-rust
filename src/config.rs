use rand::RngCore;
use std::env;

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub database_url: String,
    pub migration_database_url: Option<String>,
    pub bind_addr: String,
    pub session_secret: String,
    pub encryption_key: String,
    pub encryption_key_previous: Vec<String>,
    pub audit_checkpoint_at: Option<String>,
    pub app_origin: String,
    pub webauthn_rp_id: String,
    pub trust_proxy: bool,
    pub trusted_proxy_hops: usize,
    pub allow_insecure_http: bool,
    pub allow_private_outbound: bool,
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

fn generate_random_hex_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn is_valid_secret(s: &str) -> bool {
    s.len() >= 32 && !s.contains("CHANGE_ME")
}

impl AppConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let dev_mode = env::var("AEGIS_DEV_MODE")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let is_production = !dev_mode;

        let database_url = match env::var("DATABASE_URL") {
            Ok(url) if !url.trim().is_empty() => url,
            _ if is_production => {
                anyhow::bail!("DATABASE_URL must be configured outside AEGIS_DEV_MODE=true.");
            }
            _ => "postgresql://aegisx:aegisx@localhost:5432/aegisx_governance".to_string(),
        };

        let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| {
            let port = env::var("PORT").unwrap_or_else(|_| "3000".to_string());
            format!("127.0.0.1:{port}")
        });

        let session_secret_raw = env::var("SESSION_SECRET")
            .unwrap_or_default()
            .trim()
            .to_string();
        let resolved_session_secret = if is_valid_secret(&session_secret_raw) {
            session_secret_raw
        } else if is_production {
            anyhow::bail!(
                "SESSION_SECRET must be configured with at least 32 characters and must not contain CHANGE_ME outside AEGIS_DEV_MODE=true."
            );
        } else {
            tracing::warn!(
                "AEGIS_DEV_MODE=true: generating ephemeral per-process SESSION_SECRET. Do not use in production."
            );
            generate_random_hex_secret()
        };

        let enc_key_raw = env::var("ENCRYPTION_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        let resolved_enc_key = if is_valid_secret(&enc_key_raw) {
            enc_key_raw
        } else if is_production {
            anyhow::bail!(
                "ENCRYPTION_KEY must be configured with at least 32 characters and must not contain CHANGE_ME outside AEGIS_DEV_MODE=true."
            );
        } else {
            tracing::warn!(
                "AEGIS_DEV_MODE=true: generating ephemeral per-process ENCRYPTION_KEY. Do not use in production."
            );
            generate_random_hex_secret()
        };

        if resolved_session_secret == resolved_enc_key {
            anyhow::bail!("SESSION_SECRET and ENCRYPTION_KEY must be distinct values.");
        }

        let encryption_key_previous = env::var("ENCRYPTION_KEY_PREVIOUS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(Self {
            database_url,
            migration_database_url: env::var("MIGRATION_DATABASE_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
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
            trusted_proxy_hops: env::var("TRUSTED_PROXY_HOPS")
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|&n| n >= 1)
                .unwrap_or(1),
            allow_insecure_http: env::var("ALLOW_INSECURE_HTTP")
                .map(|v| v == "true")
                .unwrap_or(false),
            allow_private_outbound: env::var("ALLOW_PRIVATE_OUTBOUND")
                .or_else(|_| env::var("ALLOW_LOCAL_WEBHOOKS"))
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
