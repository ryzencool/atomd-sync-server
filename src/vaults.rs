use super::{App, Result, unavailable};
use crate::db::{On, sql};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

const BAD: StatusCode = StatusCode::BAD_REQUEST;
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Create {
    sync_vault_id: String,
    encrypted_name: String,
    wrapped_key_file: String,
}

pub(super) fn decode(value: &str, max: usize) -> Result<Vec<u8>> {
    let bytes = STANDARD.decode(value).map_err(|_| BAD)?;
    if bytes.is_empty() || bytes.len() > max {
        return Err(BAD);
    }
    Ok(bytes)
}

// Preserve the existing client's wrapped key bytes, never accept a raw passphrase.
fn validate(input: &Create) -> Result<(Uuid, Vec<u8>, Vec<u8>)> {
    let id = Uuid::parse_str(&input.sync_vault_id).map_err(|_| BAD)?;
    if id.simple().to_string() != input.sync_vault_id {
        return Err(BAD);
    }
    let name = decode(&input.encrypted_name, 2048)?;
    let key = decode(&input.wrapped_key_file, 16384)?;
    if !key_file(&key, &input.sync_vault_id) {
        return Err(BAD);
    }
    Ok((id, name, key))
}

/// A key file as clients write it: version 2 holds the recovery key's wrap
/// alone; version 1 (vaults made before) a passphrase's too. Wrapped keys
/// only, never a secret that opens them.
fn key_file(bytes: &[u8], sync_vault_id: &str) -> bool {
    let Ok(Value::Object(file)) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    let wrapped = |field: &str, len: usize| {
        file.get(field).and_then(Value::as_str).is_some_and(|s| {
            (field == "salt" || s.starts_with("01"))
                && s.len() == len
                && s.bytes().all(|b| b.is_ascii_hexdigit())
        })
    };
    if file.get("vault").and_then(Value::as_str) != Some(sync_vault_id) || !wrapped("recovery", 146)
    {
        return false;
    }
    match file.get("version").and_then(Value::as_u64) {
        Some(1) => {
            ["m_kib", "t", "p"].iter().all(|k| {
                matches!(
                    file.get("kdf")
                        .and_then(|kdf| kdf.get(k))
                        .and_then(Value::as_u64),
                    Some(1..=4294967295)
                )
            }) && wrapped("salt", 32)
                && wrapped("passphrase", 146)
        }
        Some(2) => file.len() == 3,
        _ => false,
    }
}

// Shared row locks keep account/device revocation ordered with this request.
pub(super) async fn account<'a>(on: impl Into<On<'a>>, device: Uuid) -> Result<Uuid> {
    sql!(
        "SELECT a.id FROM accounts a JOIN devices d ON d.account_id=a.id
        WHERE d.id=$1 AND a.disabled_at IS NULL AND d.revoked_at IS NULL FOR SHARE OF a,d"
    )
    .bind(device)
    .scalar_optional(on)
    .await
    .map_err(unavailable)?
    .ok_or(StatusCode::UNAUTHORIZED)
}

pub(super) async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Create>,
) -> Result<(StatusCode, Json<Value>)> {
    let device = app.device(&headers).await?;
    let (sync_id, name, key) = validate(&input)?;
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    let user = account(&mut tx, device).await?;
    // Count in a separate statement AFTER locking, so concurrent creates see prior commits.
    let (max_vaults, available, writable): (Option<i32>, bool, bool) = sql!(
        "SELECT max_vaults, quota_bytes IS NULL OR quota_bytes-used_bytes>reserved_bytes AS available,
        (writable_until IS NULL OR writable_until>clock_timestamp()) AS writable
        FROM storage_accounts WHERE account_id=$1 FOR UPDATE"
    )
    .bind(user)
    .fetch_optional(&mut tx)
    .await
    .map_err(unavailable)?
    .ok_or(StatusCode::FORBIDDEN)?;
    if !writable {
        return Err(StatusCode::FORBIDDEN);
    }
    if !available {
        return Err(StatusCode::INSUFFICIENT_STORAGE);
    }
    let (count, duplicate): (i64, bool) = sql!(
        "SELECT count(*),coalesce(bool_or(sync_vault_id=$2),false)
        FROM vaults WHERE billing_account_id=$1 AND deleted_at IS NULL"
    )
    .bind(user)
    .bind(sync_id.as_bytes().as_slice())
    .fetch_one(&mut tx)
    .await
    .map_err(unavailable)?;
    if duplicate {
        return Err(StatusCode::CONFLICT);
    }
    if max_vaults.is_some_and(|n| count >= i64::from(n)) {
        return Err(StatusCode::INSUFFICIENT_STORAGE);
    }
    let id: Uuid = sql!(
        "INSERT INTO vaults(billing_account_id,sync_vault_id,encrypted_name,region,revision)
        VALUES($1,$2,$3,'local',1) RETURNING id"
    )
    .bind(user)
    .bind(sync_id.as_bytes().as_slice())
    .bind(name)
    .scalar(&mut tx)
    .await
    .map_err(unavailable)?;
    sql!("INSERT INTO vault_members(vault_id,account_id,role) VALUES($1,$2,'owner')")
        .bind(id)
        .bind(user)
        .execute(&mut tx)
        .await
        .map_err(unavailable)?;
    let format = json!({"atomd-sync":2,"vault":input.sync_vault_id}).to_string();
    sql!("INSERT INTO vault_records(vault_id,record_key,data) VALUES($1,'format',$2),($1,'keys/vault.key',$3)")
        .bind(id).bind(format.as_bytes()).bind(key).execute(&mut tx).await.map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    app.events.notify(user, id, 1);
    Ok((StatusCode::CREATED, Json(json!({"id":id,"revision":"1"}))))
}

pub(super) async fn list(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>> {
    let device = app.device(&headers).await?;
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    let user = account(&mut tx, device).await?;
    // Each vault: its ID, sync ID, sealed name, region, revision and role.
    type Listed = (Uuid, String, Option<Vec<u8>>, String, i64, String);
    let rows: Vec<Listed> = sql!(
        "SELECT v.id,encode(v.sync_vault_id,'hex') AS sync_id,v.encrypted_name,v.region,v.revision,m.role
        FROM vaults v JOIN vault_members m ON m.vault_id=v.id
        WHERE m.account_id=$1 AND m.revoked_at IS NULL AND v.deleted_at IS NULL ORDER BY v.id"
    )
    .bind(user)
    .fetch_all(&mut tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    let vaults: Vec<_> = rows
        .into_iter()
        .map(|(id, sync_id, name, region, revision, role)| {
            json!({"id":id,"syncVaultId":sync_id,"encryptedName":name.map(|n|STANDARD.encode(n)),
                "region":region,"role":role,"revision":revision.to_string()})
        })
        .collect();
    Ok(Json(json!({"vaults":vaults})))
}

pub(super) async fn record(
    State(app): State<App>,
    headers: HeaderMap,
    Path((id, key)): Path<(Uuid, String)>,
) -> Result<Vec<u8>> {
    let reader = app.reader(&headers).await?;
    let key = URL_SAFE_NO_PAD.decode(key).map_err(|_| BAD)?;
    if !matches!(key.as_slice(), b"format" | b"keys/vault.key" | b"gc/epoch") {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    let user = reader.account(&mut tx, id).await?;
    let data=sql!("SELECT r.data FROM vault_records r JOIN vaults v ON v.id=r.vault_id
        JOIN vault_members m ON m.vault_id=v.id WHERE v.id=$1 AND m.account_id=$2 AND r.record_key=$3
        AND v.deleted_at IS NULL AND m.revoked_at IS NULL")
        .bind(id).bind(user).bind(std::str::from_utf8(&key).map_err(|_|BAD)?)
        .scalar_optional(&mut tx).await.map_err(unavailable)?.ok_or(StatusCode::NOT_FOUND)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(data)
}

/// Replaces the vault's key file (a new recovery key): its own vault's,
/// well formed, written by a member who may write.
pub(super) async fn put_record(
    State(app): State<App>,
    headers: HeaderMap,
    Path((id, key)): Path<(Uuid, String)>,
    body: axum::body::Bytes,
) -> Result<StatusCode> {
    let device = app.device(&headers).await?;
    if URL_SAFE_NO_PAD.decode(key).map_err(|_| BAD)? != b"keys/vault.key" || body.len() > 16384 {
        return Err(BAD);
    }
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    let user = account(&mut tx, device).await?;
    let sync_id: String = sql!(
        "SELECT encode(v.sync_vault_id,'hex') FROM vaults v JOIN vault_members m ON m.vault_id=v.id
         WHERE v.id=$1 AND m.account_id=$2 AND m.role IN ('owner','editor')
         AND v.deleted_at IS NULL AND m.revoked_at IS NULL FOR UPDATE OF v"
    )
    .bind(id)
    .bind(user)
    .scalar_optional(&mut tx)
    .await
    .map_err(unavailable)?
    .ok_or(StatusCode::NOT_FOUND)?;
    if !key_file(&body, &sync_id) {
        return Err(BAD);
    }
    sql!("UPDATE vault_records SET data=$2 WHERE vault_id=$1 AND record_key='keys/vault.key'")
        .bind(id)
        .bind(body.as_ref())
        .execute(&mut tx)
        .await
        .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod key_files {
    use super::key_file;
    use serde_json::json;

    #[test]
    fn wrapped_keys_only_in_either_version() {
        let id = "0123456789abcdef0123456789abcdef";
        let wrapped = format!("01{}", "ab".repeat(72));
        let v2 = json!({"version":2,"vault":id,"recovery":wrapped});
        assert!(key_file(v2.to_string().as_bytes(), id));
        assert!(
            !key_file(v2.to_string().as_bytes(), &"f".repeat(32)),
            "another vault's"
        );
        let v1 = json!({"version":1,"vault":id,"salt":"ab".repeat(16),"passphrase":wrapped,
            "recovery":wrapped,"kdf":{"m_kib":65536,"t":3,"p":1}});
        assert!(key_file(v1.to_string().as_bytes(), id));
        // A plain secret riding along, or a version 2 without its wrap.
        let extra = json!({"version":2,"vault":id,"recovery":wrapped,"code":"1234"});
        assert!(!key_file(extra.to_string().as_bytes(), id));
        let bare = json!({"version":2,"vault":id});
        assert!(!key_file(bare.to_string().as_bytes(), id));
        let v1_bare = json!({"version":1,"vault":id,"recovery":wrapped});
        assert!(!key_file(v1_bare.to_string().as_bytes(), id));
    }
}
