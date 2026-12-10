use std::collections::HashSet;
use std::sync::OnceLock;

use sha1::{Digest, Sha1};

use crate::security::url_guard::validate_safe_outbound_url;

static COMMON_PASSWORDS: OnceLock<HashSet<&'static str>> = OnceLock::new();

const EXTRA_COMMON_12_PLUS: &[&str] = &[
    "password1234",
    "password12345",
    "qwertyuiop12",
    "iloveyou2024",
    "123456789012",
    "admin1234567",
    "welcome12345",
    "letmein12345",
    "changeme1234",
    "trustno12345",
];

fn common_passwords() -> &'static HashSet<&'static str> {
    COMMON_PASSWORDS.get_or_init(|| {
        let mut set: HashSet<&'static str> = include_str!("common_passwords.txt")
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        set.extend(EXTRA_COMMON_12_PLUS.iter().copied());
        set
    })
}

pub fn validate_new_password(pw: &str, email: &str) -> Result<(), String> {
    let char_count = pw.chars().count();
    if char_count < 12 {
        return Err("Password must be at least 12 characters long.".to_string());
    }
    if char_count > 256 {
        return Err("Password must not exceed 256 characters.".to_string());
    }
    if pw.contains("CHANGE_ME") {
        return Err("Password must not contain placeholder values.".to_string());
    }

    let lower_pw = pw.to_lowercase();
    if let Some((local, _)) = email.trim().split_once('@') {
        let local_lower = local.trim().to_lowercase();
        if local_lower.len() >= 3 && lower_pw.contains(&local_lower) {
            return Err("Password must not contain your email local part.".to_string());
        }
    }

    let list = common_passwords();
    if list.contains(lower_pw.as_str()) {
        return Err("Password is too common. Choose a more unique password.".to_string());
    }

    let stem = lower_pw.trim_end_matches(|c: char| c.is_ascii_digit() || !c.is_alphabetic());
    if stem.len() >= 4 && list.contains(stem) {
        return Err("Password is based on a common password. Choose a more unique password.".to_string());
    }

    let unique_chars = lower_pw.chars().collect::<HashSet<_>>().len();
    if unique_chars < 4 {
        return Err("Password has too few distinct characters.".to_string());
    }

    Ok(())
}

/// Optional HIBP k-anonymity range check when `HIBP_RANGE_CHECK=true`.
pub async fn check_hibp_range_if_enabled(pw: &str) -> Result<(), String> {
    if !std::env::var("HIBP_RANGE_CHECK").is_ok_and(|v| v.eq_ignore_ascii_case("true")) {
        return Ok(());
    }
    let digest = hex::encode_upper(Sha1::digest(pw.as_bytes()));
    let (prefix, suffix) = digest.split_at(5);
    let url = format!("https://api.pwnedpasswords.com/range/{prefix}");
    let (parsed_url, addrs) = validate_safe_outbound_url(&url, false)
        .await
        .map_err(|_| "Password breach check unavailable.".to_string())?;

    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(host) = parsed_url.host_str() {
        builder = builder.resolve_to_addrs(host, &addrs);
    }
    let client = builder
        .build()
        .map_err(|_| "Password breach check unavailable.".to_string())?;

    let Ok(resp) = client
        .get(&url)
        .header("Add-Padding", "true")
        .send()
        .await
    else {
        return Ok(());
    };
    if let Ok(body) = resp.text().await {
        for line in body.lines() {
            if let Some((hash_suffix, count_str)) = line.split_once(':')
                && hash_suffix.trim().eq_ignore_ascii_case(suffix)
                && count_str.trim().parse::<u64>().unwrap_or(0) > 0
            {
                return Err(
                    "Password has appeared in a known data breach. Choose a different password."
                        .to_string(),
                );
            }
        }
    }
    Ok(())
}
