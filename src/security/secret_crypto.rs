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
    if cfg.session_secret != cfg.encryption_key {
        keys.push(derive_v1_key(&cfg.session_secret));
        keys.push(derive_legacy_key(&cfg.session_secret));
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
        if let Ok(pt) = cipher.decrypt(nonce, combined.as_slice()) {
            if let Ok(s) = String::from_utf8(pt) {
                return s;
            }
        }
    }

    String::new()
}
