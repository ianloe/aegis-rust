use aegis_rust::security::url_guard::mask_secret_value;
use std::fs;

#[test]
fn test_l4_mask_secret_hides_provider_prefix_and_telegram_disables_redirects() {
    let masked = mask_secret_value(Some("sk-ant-api03-secret1234")).unwrap();
    assert!(
        !masked.contains("sk-ant"),
        "Masked secret must not reveal key prefix: {masked}"
    );
    assert_eq!(masked, "****1234");

    let alerts = fs::read_to_string("src/governance/alerts.rs").expect("read alerts.rs");
    assert!(
        alerts.contains("Policy::none()"),
        "Telegram client must disable redirects"
    );
}
