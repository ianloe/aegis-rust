use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::config::AppConfig;

const PREFIX: &str = "enc:v1:";

fn derive_v1_key(material: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(format!("aegis-secret-encryption-v1:{material}"));
    hasher.finalize().into()
}

fn derive_legacy_key(material: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(material.as_bytes());
    hasher.finalize().into()
}

fn decryption_keys(cfg: &AppConfig) -> Vec<[u8; 32]> {
    let mut keys = vec![
        derive_v1_key(&cfg.encryption_key),
        derive_legacy_key(&cfg.encryption_key),
    ];
    for prev in &cfg.encryption_key_previous {
        if prev != &cfg.encryption_key {
            keys.push(derive_v1_key(prev));
            keys.push(derive_legacy_key(prev));
        }
    }
    keys
}

pub fn encrypt_secret(cfg: &AppConfig, plaintext: &str) -> String {
    let trimmed = plaintext.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with(PREFIX) {
        return trimmed.to_string();
    }

    let key_bytes = derive_v1_key(&cfg.encryption_key);
    let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);

    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    let nonce = Nonce::from_slice(&iv);

    let ciphertext_with_tag = match cipher.encrypt(nonce, trimmed.as_bytes()) {
        Ok(ct) => ct,
        Err(_) => return String::new(),
    };

    // aes-gcm appends 16-byte tag at the end; split to match Node's iv.tag.data format
    let tag_start = ciphertext_with_tag.len().saturating_sub(16);
    let (data, tag) = ciphertext_with_tag.split_at(tag_start);

    format!(
        "{PREFIX}{}.{}.{}",
        URL_SAFE_NO_PAD.encode(iv),
        URL_SAFE_NO_PAD.encode(tag),
        URL_SAFE_NO_PAD.encode(data)
    )
}

pub fn decrypt_secret(cfg: &AppConfig, stored: Option<&str>) -> String {
    let Some(stored) = stored else {
        return String::new();
    };
    if stored.is_empty() {
        return String::new();
    }
    if !stored.starts_with(PREFIX) {
        return stored.to_string();
    }

    let rest = &stored[PREFIX.len()..];
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.len() != 3 {
        return String::new();
    }

    let (Ok(iv), Ok(tag), Ok(data)) = (
        URL_SAFE_NO_PAD.decode(parts[0]),
        URL_SAFE_NO_PAD.decode(parts[1]),
        URL_SAFE_NO_PAD.decode(parts[2]),
    ) else {
        return String::new();
    };

    if iv.len() != 12 || tag.len() != 16 {
        return String::new();
    }

    let mut combined = Vec::with_capacity(data.len() + tag.len());
    combined.extend_from_slice(&data);
    combined.extend_from_slice(&tag);

    let nonce = Nonce::from_slice(&iv);
    for key_bytes in decryption_keys(cfg) {
        let key = Key::<Aes256Gcm>::from_slice(&key_bytes);
        let cipher = Aes256Gcm::new(key);
        if let Ok(pt) = cipher.decrypt(nonce, combined.as_slice())
            && let Ok(s) = String::from_utf8(pt)
        {
            return s;
        }
    }

    String::new()
}

/// Re-encrypts all stored secrets (TOTP secrets, alert webhooks, and AI provider API keys)
/// using the active `ENCRYPTION_KEY`, including legacy plaintext values.
pub async fn reencrypt_all_secrets(pool: &sqlx::PgPool, cfg: &AppConfig) -> anyhow::Result<usize> {
    let mut updated = 0usize;

    let users: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        r#"SELECT id, "mfaSecret", "mfaPendingSecret" FROM "User" WHERE "mfaSecret" IS NOT NULL OR "mfaPendingSecret" IS NOT NULL"#,
    )
    .fetch_all(pool)
    .await?;

    for (uid, mfa_sec, mfa_pend) in users {
        if let Some(ref s) = mfa_sec {
            let pt = decrypt_secret(cfg, Some(s));
            if !pt.is_empty() {
                let re_enc = encrypt_secret(cfg, &pt);
                sqlx::query(r#"UPDATE "User" SET "mfaSecret" = $1 WHERE id = $2"#)
                    .bind(&re_enc)
                    .bind(&uid)
                    .execute(pool)
                    .await?;
                updated += 1;
            }
        }
        if let Some(ref s) = mfa_pend {
            let pt = decrypt_secret(cfg, Some(s));
            if !pt.is_empty() {
                let re_enc = encrypt_secret(cfg, &pt);
                sqlx::query(r#"UPDATE "User" SET "mfaPendingSecret" = $1 WHERE id = $2"#)
                    .bind(&re_enc)
                    .bind(&uid)
                    .execute(pool)
                    .await?;
                updated += 1;
            }
        }
    }

    let rules: Vec<(String, Option<String>)> = sqlx::query_as(
        r#"SELECT id, "webhookUrl" FROM "AlertRule" WHERE "webhookUrl" IS NOT NULL AND "webhookUrl" <> ''"#,
    )
    .fetch_all(pool)
    .await?;

    for (rid, wh) in rules {
        if let Some(ref s) = wh {
            let pt = decrypt_secret(cfg, Some(s));
            if !pt.is_empty() {
                let re_enc = encrypt_secret(cfg, &pt);
                sqlx::query(r#"UPDATE "AlertRule" SET "webhookUrl" = $1 WHERE id = $2"#)
                    .bind(&re_enc)
                    .bind(&rid)
                    .execute(pool)
                    .await?;
                updated += 1;
            }
        }
    }

    let ai_row: Option<(String, serde_json::Value)> = sqlx::query_as(
        r#"SELECT id, "valueJson" FROM "GovernanceConfig" WHERE key = 'AI_INSIGHTS_PROVIDER'"#,
    )
    .fetch_optional(pool)
    .await?;

    if let Some((gid, mut val)) = ai_row {
        if let Some(raw_key) = val.get("apiKey").and_then(|v| v.as_str()).map(ToString::to_string) {
            if !raw_key.trim().is_empty() {
                let pt = decrypt_secret(cfg, Some(&raw_key));
                if !pt.is_empty() {
                    val["apiKey"] = serde_json::Value::String(encrypt_secret(cfg, &pt));
                    sqlx::query(r#"UPDATE "GovernanceConfig" SET "valueJson" = $1 WHERE id = $2"#)
                        .bind(&val)
                        .bind(&gid)
                        .execute(pool)
                        .await?;
                    updated += 1;
                }
            }
        }
    }

    Ok(updated)
}
