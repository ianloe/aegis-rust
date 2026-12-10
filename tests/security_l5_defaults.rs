use aegis_rust::config::AppConfig;
use std::fs;

#[test]
fn test_l5_missing_database_url_fails_outside_dev_mode() {
    unsafe {
        std::env::remove_var("AEGIS_DEV_MODE");
        std::env::remove_var("DATABASE_URL");
        std::env::set_var("SESSION_SECRET", "a".repeat(64));
        std::env::set_var("ENCRYPTION_KEY", "b".repeat(64));
    }
    assert!(
        AppConfig::from_env().is_err(),
        "DATABASE_URL must be required outside AEGIS_DEV_MODE=true"
    );
}

#[test]
fn test_l5_env_example_and_readme_hardening() {
    let env_ex = fs::read_to_string(".env.example").expect("read .env.example");
    assert!(env_ex.contains("BIND_ADDR=127.0.0.1:3000"));
    assert!(env_ex.contains("openssl rand -hex 32"));

    let readme = fs::read_to_string("README.md").expect("read README.md");
    assert!(readme.contains("Production hardening checklist"));
    assert!(readme.contains("reencrypt-secrets"));
}
