use std::collections::HashSet;
use std::sync::OnceLock;

static COMMON_PASSWORDS: OnceLock<HashSet<&'static str>> = OnceLock::new();

fn common_passwords() -> &'static HashSet<&'static str> {
    COMMON_PASSWORDS.get_or_init(|| {
        include_str!("common_passwords.txt")
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    })
}

pub fn validate_new_password(pw: &str, email: &str) -> Result<(), String> {
    if pw.len() < 12 {
        return Err("Password must be at least 12 characters long.".to_string());
    }
    if pw.len() > 256 {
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

    if common_passwords().contains(lower_pw.as_str()) {
        return Err("Password is too common. Choose a more unique password.".to_string());
    }

    Ok(())
}
