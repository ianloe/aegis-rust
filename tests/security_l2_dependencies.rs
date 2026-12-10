use std::fs;
use std::process::Command;

#[test]
fn test_l2_unused_vulnerable_dependencies_excluded() {
    let cargo_toml = fs::read_to_string("Cargo.toml").expect("read Cargo.toml");
    assert!(
        cargo_toml.contains("default-features = false"),
        "Cargo.toml must disable default features on sqlx and askama"
    );
    assert!(
        std::path::Path::new("deny.toml").exists(),
        "deny.toml must exist"
    );

    for banned in ["libsqlite3-sys", "rsa", "basic-toml"] {
        let out = Command::new(env!("CARGO"))
            .args(["tree", "-i", banned])
            .output()
            .expect("run cargo tree");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains(banned),
            "Banned/unused crate {banned} must not appear in cargo tree:\n{stdout}"
        );
    }
}
