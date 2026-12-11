mod common;

use sqlx::postgres::PgPoolOptions;

#[tokio::test]
async fn test_r2_m3_least_privilege_db_role_and_compose() {
    let Some((_app, pool, _cfg)) = common::setup_test_app().await else {
        return;
    };

    // 1. Compose & init script checks.
    assert!(
        !std::path::Path::new("docker/postgres-init/01-app-role.sql").exists(),
        "01-app-role.sql with hard-coded password must be removed"
    );
    let init_sh = std::fs::read_to_string("docker/postgres-init/01-app-role.sh")
        .expect("01-app-role.sh must exist");
    assert!(init_sh.contains("AEGIS_APP_DB_PASSWORD"));

    let compose = std::fs::read_to_string("docker-compose.yml").unwrap();
    assert!(compose.contains("AEGIS_APP_DB_USER"));
    assert!(compose.contains("AEGIS_APP_DB_PASSWORD:?"));
    assert!(compose.contains("MIGRATION_DATABASE_URL"));

    // 2. Superuser check rejects superuser connection.
    let super_check = aegis_rust::db::ensure_non_superuser_db_role(&pool).await;
    assert!(
        super_check.is_err(),
        "Superuser pool must be rejected by ensure_non_superuser_db_role"
    );

    // 3. Create an unprivileged role for this test and verify it cannot DELETE audit rows or DROP TRIGGER.
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let role_name = format!("aegis_app_test_{}", &suffix[..8]);
    let role_pw = format!("TestAppPass_{suffix}");
    let schema_row: (String,) = sqlx::query_as("SELECT current_schema()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let schema = schema_row.0;

    sqlx::query(&format!(
        "CREATE ROLE \"{role_name}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{role_pw}'"
    ))
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(&format!(
        "GRANT USAGE ON SCHEMA \"{schema}\" TO \"{role_name}\""
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(&format!(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA \"{schema}\" TO \"{role_name}\""
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(&format!(
        "REVOKE UPDATE, DELETE, TRUNCATE ON \"{schema}\".\"AuditLogEntry\" FROM \"{role_name}\""
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(&format!(
        "GRANT SELECT, INSERT ON \"{schema}\".\"AuditLogEntry\" TO \"{role_name}\""
    ))
    .execute(&pool)
    .await
    .unwrap();

    let base_url = std::env::var("TEST_DATABASE_URL").unwrap();
    let mut parsed = url::Url::parse(&base_url).unwrap();
    parsed.set_username(&role_name).unwrap();
    parsed.set_password(Some(&role_pw)).unwrap();

    let app_pool = PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _| {
            let s = schema.clone();
            Box::pin(async move {
                sqlx::Executor::execute(conn, format!("SET search_path TO \"{s}\"").as_str())
                    .await?;
                Ok(())
            })
        })
        .connect(parsed.as_str())
        .await
        .unwrap();

    // Non-superuser check passes.
    assert!(
        aegis_rust::db::ensure_non_superuser_db_role(&app_pool)
            .await
            .is_ok()
    );

    // Cannot DELETE from AuditLogEntry.
    let del_res = sqlx::query(r#"DELETE FROM "AuditLogEntry""#)
        .execute(&app_pool)
        .await;
    assert!(
        del_res.is_err(),
        "App role must not be able to DELETE audit rows"
    );

    // Cannot DROP TRIGGER on AuditLogEntry.
    let drop_res = sqlx::query(r#"DROP TRIGGER audit_log_append_only ON "AuditLogEntry""#)
        .execute(&app_pool)
        .await;
    assert!(
        drop_res.is_err(),
        "App role must not be able to DROP TRIGGER"
    );

    app_pool.close().await;
    let _ = sqlx::query(&format!(
        "REASSIGN OWNED BY \"{role_name}\" TO CURRENT_USER"
    ))
    .execute(&pool)
    .await;
    let _ = sqlx::query(&format!("DROP OWNED BY \"{role_name}\""))
        .execute(&pool)
        .await;
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS \"{role_name}\""))
        .execute(&pool)
        .await;
}
