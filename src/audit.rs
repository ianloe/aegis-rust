use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};

#[derive(Debug, Clone)]
pub struct AuditInput {
    pub actor_id: Option<String>,
    pub actor_email: String,
    pub action: String,
    pub entity_type: String,
    pub entity_id: String,
    pub before_state: Option<Value>,
    pub after_state: Option<Value>,
}

fn canonicalize(val: &Value) -> Value {
    match val {
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize).collect()),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = Map::new();
            for k in keys {
                sorted.insert(k.clone(), canonicalize(&map[k]));
            }
            Value::Object(sorted)
        }
        _ => val.clone(),
    }
}

pub fn compute_audit_entry_hash(
    prev_hash: &str,
    actor_id: Option<&str>,
    actor_email: &str,
    action: &str,
    entity_type: &str,
    entity_id: &str,
    before_state: Option<&Value>,
    after_state: Option<&Value>,
    created_at: DateTime<Utc>,
) -> String {
    let payload = json!({
        "prevHash": prev_hash,
        "actorId": actor_id,
        "actorEmail": actor_email,
        "action": action,
        "entityType": entity_type,
        "entityId": entity_id,
        "beforeState": before_state.unwrap_or(&Value::Null),
        "afterState": after_state.unwrap_or(&Value::Null),
        "createdAt": created_at.to_rfc3339_opts(SecondsFormat::Millis, true),
    });
    let canonical = serde_json::to_string(&canonicalize(&payload)).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

fn compute_legacy_hash(
    prev_hash: &str,
    actor_id: Option<&str>,
    actor_email: &str,
    action: &str,
    entity_type: &str,
    entity_id: &str,
    before_state: Option<&Value>,
    after_state: Option<&Value>,
) -> String {
    let payload = json!({
        "prevHash": prev_hash,
        "actorId": actor_id,
        "actorEmail": actor_email,
        "action": action,
        "entityType": entity_type,
        "entityId": entity_id,
        "beforeState": before_state.unwrap_or(&Value::Null),
        "afterState": after_state.unwrap_or(&Value::Null),
    });
    let canonical = serde_json::to_string(&payload).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

pub async fn append_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    input: AuditInput,
) -> Result<String, sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(948271)")
        .execute(&mut **tx)
        .await?;

    let latest: Option<(Option<String>,)> = sqlx::query_as(
        r#"
        SELECT "entryHash"
        FROM "AuditLogEntry"
        ORDER BY "createdAt" DESC, id DESC
        LIMIT 1
        "#,
    )
    .fetch_optional(&mut **tx)
    .await?;

    let prev_hash = latest
        .and_then(|r| r.0)
        .unwrap_or_else(|| "GENESIS".to_string());
    let created_at = Utc::now();
    let entry_hash = compute_audit_entry_hash(
        &prev_hash,
        input.actor_id.as_deref(),
        &input.actor_email,
        &input.action,
        &input.entity_type,
        &input.entity_id,
        input.before_state.as_ref(),
        input.after_state.as_ref(),
        created_at,
    );

    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        r#"
        INSERT INTO "AuditLogEntry"
          (id, "actorId", "actorEmail", action, "entityType", "entityId", "beforeState", "afterState", "prevHash", "entryHash", "createdAt")
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        "#,
    )
    .bind(&id)
    .bind(&input.actor_id)
    .bind(&input.actor_email)
    .bind(&input.action)
    .bind(&input.entity_type)
    .bind(&input.entity_id)
    .bind(&input.before_state)
    .bind(&input.after_state)
    .bind(&prev_hash)
    .bind(&entry_hash)
    .bind(created_at)
    .execute(&mut **tx)
    .await?;

    Ok(id)
}

pub async fn write_audit_log(pool: &PgPool, input: AuditInput) -> Result<String, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let id = append_audit_in_tx(&mut tx, input).await?;
    tx.commit().await?;
    Ok(id)
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditChainVerification {
    pub valid: bool,
    pub checked: usize,
    pub broken_entry_id: Option<String>,
}

pub async fn verify_audit_log_chain(
    pool: &PgPool,
    checkpoint_after: Option<DateTime<Utc>>,
) -> Result<AuditChainVerification, sqlx::Error> {
    let batch_size: i64 = 1000;
    let mut offset: i64 = 0;
    let mut previous_chained_hash: Option<String> = None;
    let mut checked: usize = 0;

    loop {
        let rows: Vec<(
            String,
            Option<String>,
            String,
            String,
            String,
            String,
            Option<Value>,
            Option<Value>,
            Option<String>,
            Option<String>,
            DateTime<Utc>,
        )> = sqlx::query_as(
            r#"
            SELECT id, "actorId", "actorEmail", action, "entityType", "entityId",
                   "beforeState", "afterState", "prevHash", "entryHash", "createdAt"
            FROM "AuditLogEntry"
            ORDER BY "createdAt" ASC, id ASC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(batch_size)
        .bind(offset)
        .fetch_all(pool)
        .await?;

        if rows.is_empty() {
            break;
        }

        let row_count = rows.len() as i64;
        for (
            id,
            actor_id,
            actor_email,
            action,
            entity_type,
            entity_id,
            before_state,
            after_state,
            prev_hash,
            entry_hash,
            created_at,
        ) in rows
        {
            let Some(entry_hash_val) = entry_hash else {
                previous_chained_hash = None;
                continue;
            };

            checked += 1;
            if let Some(ref prev_expected) = previous_chained_hash {
                if prev_hash.as_deref() != Some(prev_expected.as_str()) {
                    return Ok(AuditChainVerification {
                        valid: false,
                        checked,
                        broken_entry_id: Some(id),
                    });
                }
            }

            let should_verify_content = checkpoint_after
                .map(|cp| created_at >= cp)
                .unwrap_or(true);

            if should_verify_content {
                let p_hash = prev_hash.as_deref().unwrap_or("GENESIS");
                let v2 = compute_audit_entry_hash(
                    p_hash,
                    actor_id.as_deref(),
                    &actor_email,
                    &action,
                    &entity_type,
                    &entity_id,
                    before_state.as_ref(),
                    after_state.as_ref(),
                    created_at,
                );
                let legacy = compute_legacy_hash(
                    p_hash,
                    actor_id.as_deref(),
                    &actor_email,
                    &action,
                    &entity_type,
                    &entity_id,
                    before_state.as_ref(),
                    after_state.as_ref(),
                );
                if v2 != entry_hash_val && legacy != entry_hash_val {
                    return Ok(AuditChainVerification {
                        valid: false,
                        checked,
                        broken_entry_id: Some(id),
                    });
                }
            }

            previous_chained_hash = Some(entry_hash_val);
        }

        if row_count < batch_size {
            break;
        }
        offset += row_count;
    }

    Ok(AuditChainVerification {
        valid: true,
        checked,
        broken_entry_id: None,
    })
}
