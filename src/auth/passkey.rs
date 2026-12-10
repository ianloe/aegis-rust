use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::{
    config::AppConfig,
    error::{AppError, AppResult},
};

pub fn build_webauthn(cfg: &AppConfig) -> AppResult<Webauthn> {
    let rp_origin = Url::parse(&cfg.app_origin)
        .map_err(|_| AppError::Internal(anyhow::anyhow!("Invalid APP_ORIGIN URL")))?;
    WebauthnBuilder::new(&cfg.webauthn_rp_id, &rp_origin)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("WebAuthn configuration error: {e}")))?
        .rp_name("Aegis AI Governance")
        .build()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("WebAuthn build error: {e}")))
}

pub fn user_unique_id(user_id: &str) -> Uuid {
    if let Ok(u) = Uuid::parse_str(user_id) {
        return u;
    }
    let digest = Sha256::digest(user_id.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(bytes)
}
