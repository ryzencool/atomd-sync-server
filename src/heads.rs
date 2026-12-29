//! The vault row serializes every revision change. Device bindings and heads
//! are updated in the same transaction as the revision, never independently.
use crate::db::{Tx, sql};
use crate::{
    App, Result, unavailable,
    vaults::{account, decode},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode as S, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

fn sync_id(raw: &str) -> Result<[u8; 16]> {
    let id = Uuid::parse_str(raw).map_err(|_| S::BAD_REQUEST)?;
    if raw != id.simple().to_string() {
        return Err(S::BAD_REQUEST);
    }
    Ok(*id.as_bytes())
}

struct Write {
    events: crate::events::Hub,
    push: Option<crate::push::Push>,
    /// The installation writing.
    device: Uuid,
    tx: Tx,
    vault: Uuid,
    user: Uuid,
    revision: i64,
    epoch: i32,
}

impl Write {
    async fn begin(app: &App, device: Uuid, vault: Uuid) -> Result<Self> {
        let mut tx = app.db.begin().await.map_err(unavailable)?;
        let user = account(&mut tx, device).await?;
        // Take the write lock up front: two SHARE -> UPDATE upgrades could deadlock.
        let (revision, epoch, role, payer): (i64, i32, String, Uuid) = sql!(
            "SELECT v.revision,v.key_epoch,m.role,v.billing_account_id
             FROM vaults v JOIN vault_members m ON m.vault_id=v.id
             WHERE v.id=$1 AND m.account_id=$2 AND v.deleted_at IS NULL AND m.revoked_at IS NULL
             FOR NO KEY UPDATE OF v FOR SHARE OF m"
        )
        .bind(vault)
        .bind(user)
        .fetch_optional(&mut tx)
        .await
        .map_err(unavailable)?
        .ok_or(S::NOT_FOUND)?;
        if !matches!(role.as_str(), "owner" | "editor") {
            return Err(S::FORBIDDEN);
        }
        // A full account can still publish the objects it just paid for.
        let active: bool = sql!(
            "SELECT writable_until IS NULL OR writable_until>clock_timestamp()
            FROM storage_accounts WHERE account_id=$1 FOR SHARE"
        )
        .bind(payer)
        .scalar(&mut tx)
        .await
        .map_err(unavailable)?;
        if !active {
            return Err(S::FORBIDDEN);
        }
        Ok(Self {
            events: app.events.clone(),
            push: app.push.clone(),
            device,
            tx,
            vault,
            user,
            revision,
            epoch,
        })
    }

    async fn finish(mut self, changed: bool, version: i64) -> Result<Json<Value>> {
        if changed {
            self.revision =
                sql!("UPDATE vaults SET revision=revision+1 WHERE id=$1 RETURNING revision")
                    .bind(self.vault)
                    .scalar(&mut self.tx)
                    .await
                    .map_err(unavailable)?;
        }
        let members = if changed {
            sql!("SELECT account_id FROM vault_members WHERE vault_id=$1 AND revoked_at IS NULL")
                .bind(self.vault)
                .scalars::<Uuid>(&mut self.tx)
                .await
                .map_err(unavailable)?
        } else {
            Vec::new()
        };
        self.tx.commit().await.map_err(unavailable)?;
        for user in &members {
            self.events.notify(*user, self.vault, self.revision);
        }
        if let Some(push) = self.push.as_ref().filter(|_| !members.is_empty()) {
            push.changed(self.vault, self.device);
        }
        Ok(Json(
            json!({"revision":self.revision.to_string(),"version":version.to_string()}),
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    record: String,
}

pub(super) async fn register(
    State(app): State<App>,
    Path((vault, raw)): Path<(Uuid, String)>,
    headers: HeaderMap,
    Json(input): Json<Registration>,
) -> Result<Json<Value>> {
    let device = app.device(&headers).await?;
    let id = sync_id(&raw)?;
    let record = decode(&input.record, 16384)?;
    let mut w = Write::begin(&app, device, vault).await?;
    let row: Option<(Option<Uuid>, Option<Vec<u8>>, i64)> = sql!(
        "SELECT device_id,encrypted_device_record,version FROM vault_heads
        WHERE vault_id=$1 AND sync_device_id=$2 FOR UPDATE"
    )
    .bind(vault)
    .bind(id.as_slice())
    .fetch_optional(&mut w.tx)
    .await
    .map_err(unavailable)?;
    let version = if let Some((owner, old, version)) = row {
        if owner != Some(device) {
            return Err(S::CONFLICT);
        }
        if old.as_ref() == Some(&record) {
            return w.finish(false, version).await;
        }
        sql!(
            "UPDATE vault_heads SET encrypted_device_record=$3,updated_at=now()
            WHERE vault_id=$1 AND sync_device_id=$2"
        )
        .bind(vault)
        .bind(id.as_slice())
        .bind(record)
        .execute(&mut w.tx)
        .await
        .map_err(unavailable)?;
        version
    } else {
        sql!(
            "INSERT INTO vault_heads(vault_id,sync_device_id,account_id,device_id,
            encrypted_device_record,key_epoch) VALUES($1,$2,$3,$4,$5,$6)"
        )
        .bind(vault)
        .bind(id.as_slice())
        .bind(w.user)
        .bind(device)
        .bind(record)
        .bind(w.epoch)
        .execute(&mut w.tx)
        .await
        .map_err(unavailable)?;
        0
    };
    w.finish(true, version).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Publication {
    expected_version: String,
    operation_id: Uuid,
    key_epoch: i32,
    head: String,
}

pub(super) async fn publish(
    State(app): State<App>,
    Path((vault, raw)): Path<(Uuid, String)>,
    headers: HeaderMap,
    Json(input): Json<Publication>,
) -> Result<Json<Value>> {
    let device = app.device(&headers).await?;
    let id = sync_id(&raw)?;
    let head = decode(&input.head, 16384)?;
    let expected = input
        .expected_version
        .parse::<i64>()
        .map_err(|_| S::BAD_REQUEST)?;
    if expected < 0 || expected.to_string() != input.expected_version || input.operation_id.is_nil()
    {
        return Err(S::BAD_REQUEST);
    }
    let next = expected.checked_add(1).ok_or(S::BAD_REQUEST)?;
    let mut w = Write::begin(&app, device, vault).await?;
    if input.key_epoch != w.epoch {
        return Err(S::CONFLICT);
    }
    let (version, epoch, operation, old): (i64, i32, Option<Uuid>, Option<Vec<u8>>) = sql!(
        "SELECT version,key_epoch,last_operation_id,encrypted_head FROM vault_heads
        WHERE vault_id=$1 AND sync_device_id=$2 AND device_id=$3 FOR UPDATE"
    )
    .bind(vault)
    .bind(id.as_slice())
    .bind(device)
    .fetch_optional(&mut w.tx)
    .await
    .map_err(unavailable)?
    .ok_or(S::CONFLICT)?;
    if operation == Some(input.operation_id) {
        if version == next && epoch == w.epoch && old.as_ref() == Some(&head) {
            return w.finish(false, version).await;
        }
        return Err(S::CONFLICT);
    }
    if version != expected {
        return Err(S::CONFLICT);
    }
    sql!("UPDATE vault_heads SET encrypted_head=$3,version=$4,last_operation_id=$5,key_epoch=$6,updated_at=now()
        WHERE vault_id=$1 AND sync_device_id=$2")
        .bind(vault).bind(id.as_slice()).bind(head).bind(next).bind(input.operation_id).bind(w.epoch)
        .execute(&mut w.tx).await.map_err(unavailable)?;
    w.finish(true, next).await
}

pub(super) async fn state(
    State(app): State<App>,
    Path(vault): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response> {
    let reader = app.reader(&headers).await?;
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    // One snapshot for the revision and the heads. SQLite's transaction
    // is one already: nothing writes while it reads.
    if let Some(conn) = tx.pg() {
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(conn)
            .await
            .map_err(unavailable)?;
    }
    let user = reader.account(&mut tx, vault).await?;
    let (revision, epoch): (i64, i32) = sql!(
        "SELECT v.revision,v.key_epoch FROM vaults v JOIN vault_members m ON m.vault_id=v.id
        WHERE v.id=$1 AND m.account_id=$2 AND v.deleted_at IS NULL AND m.revoked_at IS NULL"
    )
    .bind(vault)
    .bind(user)
    .fetch_optional(&mut tx)
    .await
    .map_err(unavailable)?
    .ok_or(S::NOT_FOUND)?;
    let tag = format!("\"{vault}:{revision}\"");
    let etag = [(header::ETAG, tag.as_str())];
    if headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .any(|s| s == "*" || s.strip_prefix("W/").unwrap_or(s) == tag)
    {
        tx.commit().await.map_err(unavailable)?;
        return Ok((S::NOT_MODIFIED, etag).into_response());
    }
    // Each head: its device's ID, record, head, version and key epoch.
    type Head = (String, Option<Vec<u8>>, Option<Vec<u8>>, i64, i32);
    let rows: Vec<Head> = sql!(
        "SELECT encode(sync_device_id,'hex') AS id,encrypted_device_record,
               encrypted_head,version,key_epoch
        FROM vault_heads WHERE vault_id=$1 ORDER BY sync_device_id"
    )
    .bind(vault)
    .fetch_all(&mut tx)
    .await
    .map_err(unavailable)?;
    let moved: Option<Vec<u8>> =
        sql!("SELECT data FROM vault_records WHERE vault_id=$1 AND record_key='heads/moved'")
            .bind(vault)
            .scalar_optional(&mut tx)
            .await
            .map_err(unavailable)?;
    let removed: Vec<(String, Vec<u8>)> = sql!(
        "SELECT encode(sync_device_id,'hex') AS id,record
        FROM vault_removed_devices WHERE vault_id=$1 ORDER BY sync_device_id"
    )
    .bind(vault)
    .fetch_all(&mut tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    let removed: Vec<_> = removed
        .into_iter()
        .map(|(id, record)| json!({"syncDeviceId":id,"record":STANDARD.encode(record)}))
        .collect();
    let mut heads = Vec::new();
    let mut devices = Vec::new();
    for (id, record, head, version, epoch) in rows {
        if let Some(bytes) = record {
            devices.push(json!({"syncDeviceId":id,"record":STANDARD.encode(bytes)}));
        }
        if let Some(bytes) = head {
            heads.push(json!({"syncDeviceId":id,"head":STANDARD.encode(bytes),"version":version.to_string(),"keyEpoch":epoch}));
        }
    }
    let data = json!({"revision":revision.to_string(),"keyEpoch":epoch,"heads":heads,"devices":devices,"removed":removed,"moved":moved.map(|b|STANDARD.encode(b))});
    Ok((etag, Json(data)).into_response())
}

/// The mark that a device was removed from the vault, sealed (only its
/// devices read it, with the heads: [`state`]). The first one stands. Its
/// record and head stay, and it need not have written here: a vault moved
/// to this server brings the marks along. The read keys to this vault
/// that the device made end.
pub(super) async fn remove(
    State(app): State<App>,
    Path((vault, raw)): Path<(Uuid, String)>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Value>> {
    let id = sync_id(&raw)?;
    if body.is_empty() || body.len() > 16384 {
        return Err(S::BAD_REQUEST);
    }
    let device = app.device(&headers).await?;
    let mut w = Write::begin(&app, device, vault).await?;
    let new = sql!(
        "INSERT INTO vault_removed_devices(vault_id,sync_device_id,record) VALUES($1,$2,$3)
        ON CONFLICT (vault_id,sync_device_id) DO NOTHING"
    )
    .bind(vault)
    .bind(id.as_slice())
    .bind(body.as_ref())
    .execute(&mut w.tx)
    .await
    .map_err(unavailable)?;
    // Also when the mark was there: its first may be the device's own.
    crate::read_keys::end_of_removed(&mut w.tx, vault, &id, device).await?;
    w.finish(new > 0, 0).await
}

/// The note that the vault went elsewhere, sealed (only its devices read
/// it): left by the device that moved it, read with the heads ([`state`]).
pub(super) async fn put_moved(
    State(app): State<App>,
    headers: HeaderMap,
    Path(vault): Path<Uuid>,
    body: axum::body::Bytes,
) -> Result<Json<Value>> {
    if body.is_empty() || body.len() > 16384 {
        return Err(S::BAD_REQUEST);
    }
    let device = app.device(&headers).await?;
    let mut w = Write::begin(&app, device, vault).await?;
    sql!(
        "INSERT INTO vault_records(vault_id,record_key,data) VALUES($1,'heads/moved',$2)
        ON CONFLICT (vault_id,record_key) DO UPDATE SET data=excluded.data,version=vault_records.version+1"
    )
    .bind(vault)
    .bind(body.as_ref())
    .execute(&mut w.tx)
    .await
    .map_err(unavailable)?;
    w.finish(true, 0).await
}

/// The note taken away: the vault came back here.
pub(super) async fn drop_moved(
    State(app): State<App>,
    headers: HeaderMap,
    Path(vault): Path<Uuid>,
) -> Result<Json<Value>> {
    let device = app.device(&headers).await?;
    let mut w = Write::begin(&app, device, vault).await?;
    let gone = sql!("DELETE FROM vault_records WHERE vault_id=$1 AND record_key='heads/moved'")
        .bind(vault)
        .execute(&mut w.tx)
        .await
        .map_err(unavailable)?;
    w.finish(gone > 0, 0).await
}
