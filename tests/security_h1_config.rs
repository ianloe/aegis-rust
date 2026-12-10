use aegis_rust::config::AppConfig;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn with_env<F: FnOnce()>(vars: &[(&str, Option<&str>)], f: F) {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved: Vec<(&str, Option<String>)> = vars
        .iter()
        .map(|(k, _)| (*k, std::env::var(k).ok()))
        .collect();

    for (k, v) in vars {
        unsafe {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }

    f();

    for (k, old) in saved {
        unsafe {
            match old {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

#[test]
fn test_h1_missing_secret_without_dev_mode_fails() {
    with_env(
        &[
            ("AEGIS_DEV_MODE", None),
            ("RUST_ENV", None),
            ("NODE_ENV", None),
            ("SESSION_SECRET", None),
            ("ENCRYPTION_KEY", None),
        ],
        || {
            assert!(
                AppConfig::from_env().is_err(),
                "Missing SESSION_SECRET outside dev mode must fail"
            );
        },
    );
}

#[test]
fn test_h1_equal_session_and_encryption_secrets_fail() {
    let same = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    with_env(
        &[
            ("AEGIS_DEV_MODE", None),
            ("SESSION_SECRET", Some(same)),
            ("ENCRYPTION_KEY", Some(same)),
        ],
        || {
            assert!(
                AppConfig::from_env().is_err(),
                "Equal SESSION_SECRET and ENCRYPTION_KEY must fail"
            );
        },
    );
}

#[test]
fn test_h1_dev_mode_generates_unique_random_secrets_and_default_localhost_bind() {
    with_env(
        &[
            ("AEGIS_DEV_MODE", Some("true")),
            ("SESSION_SECRET", None),
            ("ENCRYPTION_KEY", None),
            ("BIND_ADDR", None),
            ("PORT", None),
        ],
        || {
            let c1 = AppConfig::from_env().expect("dev mode config 1");
            let c2 = AppConfig::from_env().expect("dev mode config 2");
            assert_ne!(
                c1.session_secret, c2.session_secret,
                "Dev mode must generate per-process random secrets"
            );
            assert_ne!(c1.session_secret, c1.encryption_key);
            assert_eq!(c1.bind_addr, "127.0.0.1:3000");
        },
    );
}
