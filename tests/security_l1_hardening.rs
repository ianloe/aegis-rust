mod common;

use std::fs;

#[test]
fn test_l1_dockerfile_and_compose_hardening() {
    let dockerfile = fs::read_to_string("Dockerfile").expect("read Dockerfile");
    assert!(
        dockerfile.contains("USER aegis"),
        "Dockerfile must run as non-root user aegis"
    );
    assert!(
        dockerfile.contains("libssl3"),
        "Dockerfile must install libssl3 explicitly for webauthn-rs OpenSSL linking"
    );
    assert!(
        dockerfile.contains("@sha256:"),
        "Dockerfile must pin base images by digest"
    );
    assert!(
        dockerfile.contains("sha256sum -c"),
        "Dockerfile must verify Tailwind download against a pinned SHA-256"
    );
    assert!(
        dockerfile.contains("HEALTHCHECK"),
        "Dockerfile must define HEALTHCHECK"
    );

    let compose = fs::read_to_string("docker-compose.yml").expect("read docker-compose.yml");
    assert!(compose.contains("read_only: true"));
    assert!(compose.contains("no-new-privileges:true"));
    assert!(compose.contains("ALL"));
    assert!(compose.contains("ENCRYPTION_KEY:?"));
    assert!(!compose.contains("RUST_ENV"));
}

#[tokio::test]
async fn test_l1_audit_log_append_only_db_trigger() {
    let Some((_app, pool, _cfg)) = common::setup_test_app().await else {
        return;
    };

    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "AuditLogEntry" (id, "actorEmail", action, "entityType", "entityId", "prevHash", "entryHash", "createdAt")
        VALUES ($1, 'l1@example.com', 'L1_TEST', 'TEST', $1, 'GENESIS', 'hash1', NOW())
        "#,
    )
    .bind(&id)
    .execute(&pool)
    .await
    .unwrap();

    let upd = sqlx::query(r#"UPDATE "AuditLogEntry" SET action = 'TAMPERED' WHERE id = $1"#)
        .bind(&id)
        .execute(&pool)
        .await
        .expect_err("UPDATE on AuditLogEntry must be blocked by DB trigger");
    assert!(upd.to_string().contains("append-only"));

    let del = sqlx::query(r#"DELETE FROM "AuditLogEntry" WHERE id = $1"#)
        .bind(&id)
        .execute(&pool)
        .await
        .expect_err("DELETE on AuditLogEntry must be blocked by DB trigger");
    assert!(del.to_string().contains("append-only"));
}
