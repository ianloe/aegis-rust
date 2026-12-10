use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use subtle::ConstantTimeEq;

const BASE32_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    let mut output = String::new();

    for &byte in data {
        value = (value << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            let idx = ((value >> (bits - 5)) & 31) as usize;
            output.push(BASE32_ALPHABET[idx] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        let idx = ((value << (5 - bits)) & 31) as usize;
        output.push(BASE32_ALPHABET[idx] as char);
    }
    output
}

pub fn base32_decode(input: &str) -> Vec<u8> {
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    let mut bytes = Vec::new();

    for ch in input.to_ascii_uppercase().chars() {
        if ch == '=' || ch.is_whitespace() {
            continue;
        }
        if let Some(idx) = BASE32_ALPHABET.iter().position(|&b| b as char == ch) {
            value = (value << 5) | (idx as u32);
            bits += 5;
            if bits >= 8 {
                bytes.push(((value >> (bits - 8)) & 0xff) as u8);
                bits -= 8;
            }
        }
    }
    bytes
}

pub fn generate_totp_secret() -> String {
    let mut buf = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut buf);
    base32_encode(&buf)
}

pub fn build_otpauth_uri(email: &str, secret: &str, issuer: &str) -> String {
    let label = url::form_urlencoded::byte_serialize(format!("{issuer}:{email}").as_bytes())
        .collect::<String>();
    let enc_secret = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect::<String>();
    let enc_issuer = url::form_urlencoded::byte_serialize(issuer.as_bytes()).collect::<String>();
    format!(
        "otpauth://totp/{label}?secret={enc_secret}&issuer={enc_issuer}&algorithm=SHA1&digits=6&period=30"
    )
}

pub fn generate_totp_code(secret: &str, timestamp_ms: i64, step_seconds: i64) -> String {
    let key = base32_decode(secret);
    let counter = (timestamp_ms / 1000 / step_seconds) as u64;
    let counter_bytes = counter.to_be_bytes();

    let mut mac = Hmac::<Sha1>::new_from_slice(&key).expect("HMAC accepts any key length");
    mac.update(&counter_bytes);
    let hmac = mac.finalize().into_bytes();

    let offset = (hmac[hmac.len() - 1] & 0x0f) as usize;
    let code_int = ((u32::from(hmac[offset]) & 0x7f) << 24)
        | (u32::from(hmac[offset + 1]) << 16)
        | (u32::from(hmac[offset + 2]) << 8)
        | u32::from(hmac[offset + 3]);

    format!("{:06}", code_int % 1_000_000)
}

pub struct TotpCheckResult {
    pub valid: bool,
    pub step: Option<i64>,
}

pub fn verify_totp_code_with_step(
    secret: &str,
    code: &str,
    window: i64,
    timestamp_ms: i64,
    last_used_step: Option<i64>,
) -> TotpCheckResult {
    let normalized: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if normalized.len() != 6 || !normalized.chars().all(|c| c.is_ascii_digit()) {
        return TotpCheckResult {
            valid: false,
            step: None,
        };
    }

    let base_step = timestamp_ms / 1000 / 30;
    for offset in -window..=window {
        let step = base_step + offset;
        if let Some(last) = last_used_step {
            if step <= last {
                continue;
            }
        }
        let candidate = generate_totp_code(secret, step * 30_000, 30);
        if candidate.as_bytes().ct_eq(normalized.as_bytes()).into() {
            return TotpCheckResult {
                valid: true,
                step: Some(step),
            };
        }
    }

    TotpCheckResult {
        valid: false,
        step: None,
    }
}

pub fn verify_totp_code(secret: &str, code: &str, window: i64, timestamp_ms: i64) -> bool {
    verify_totp_code_with_step(secret, code, window, timestamp_ms, None).valid
}
