pub mod demo_seed;
pub mod seed;

pub async fn ensure_non_superuser_db_role(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    let row: (bool, String) =
        sqlx::query_as("SELECT rolsuper, rolname FROM pg_roles WHERE rolname = current_user")
            .fetch_one(pool)
            .await?;
    if row.0 {
        anyhow::bail!(
            "Runtime database role '{}' must not have rolsuper outside AEGIS_DEV_MODE=true.",
            row.1
        );
    }
    Ok(())
}
