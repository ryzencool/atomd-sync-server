//! Object admission: write immutable bytes under a fresh, server-generated ID.
//! Only committed ready rows make a file visible. No client paths reach disk.
use super::{App, Result, unavailable, vaults::account};
use crate::db::{Tx, sql};
use axum::{
    Json,
    body::{Body, to_bytes},
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode as S},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

const MAX_BYTES: usize = 8 << 20;

fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid(key: &str) -> bool {
    if let Some(rest) = key.strip_prefix("objects/") {
        rest.split_once('/')
            .is_some_and(|(a, b)| hex(a, 2) && hex(b, 62))
    } else if let Some(pack) = key.strip_prefix("packs/") {
        hex(pack.strip_suffix(".idx").unwrap_or(pack), 32)
    } else {
        false
    }
}
fn decode(encoded: &str) -> Result<String> {
    let key = String::from_utf8(
        URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| S::BAD_REQUEST)?,
    )
    .map_err(|_| S::BAD_REQUEST)?;
    if !valid(&key) {
        return Err(S::BAD_REQUEST);
    }
    Ok(key)
}

async fn access(app: &App, device: Uuid, vault: Uuid, write: bool) -> Result<(Tx, Uuid)> {
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    let user = account(&mut tx, device).await?;
    let (payer, role): (Uuid, String) = sql!(
        "SELECT v.billing_account_id,m.role FROM vaults v JOIN vault_members m ON m.vault_id=v.id
         WHERE v.id=$1 AND m.account_id=$2 AND v.deleted_at IS NULL AND m.revoked_at IS NULL
         FOR SHARE OF v,m"
    )
    .bind(vault)
    .bind(user)
    .fetch_optional(&mut tx)
    .await
    .map_err(unavailable)?
    .ok_or(S::NOT_FOUND)?;
    if write && !matches!(role.as_str(), "owner" | "editor") {
        return Err(S::FORBIDDEN);
    }
    Ok((tx, payer))
}

enum Admission {
    Ready(Uuid),
    Busy,
    Reserved(Reservation),
}
struct Reservation {
    payer: Uuid,
    vault: Uuid,
    id: Uuid,
    size: i64,
}

// All transitions lock the billing account before touching its object rows.
async fn lock_budget(tx: &mut Tx, payer: Uuid) -> Result<()> {
    sql!("SELECT account_id FROM storage_accounts WHERE account_id=$1 FOR UPDATE")
        .bind(payer)
        .scalar::<Uuid>(tx)
        .await
        .map_err(unavailable)?;
    Ok(())
}

// Reclaim interrupted uploads lazily on the next write. Never unlink a blob:
// a storage timeout or an ambiguous database commit can leave it on disk.
async fn release(tx: &mut Tx, payer: Uuid, id: Option<Uuid>) -> Result<()> {
    // The rows removed, then the sum of exactly those.
    let sizes: Vec<i64> = sql!(
        "DELETE FROM storage_objects
        WHERE status='pending' AND vault_id IN (SELECT id FROM vaults WHERE billing_account_id=$1)
        AND (upload_id=$2 OR ($2 IS NULL AND reservation_expires_at<=now()))
        RETURNING size_bytes"
    )
    .bind(payer)
    .bind(id)
    .scalars(&mut *tx)
    .await
    .map_err(unavailable)?;
    if !sizes.is_empty() {
        sql!("UPDATE storage_accounts SET reserved_bytes=reserved_bytes-$2 WHERE account_id=$1")
            .bind(payer)
            .bind(sizes.iter().sum::<i64>())
            .execute(tx)
            .await
            .map_err(unavailable)?;
    }
    Ok(())
}

async fn reserve(app: &App, device: Uuid, vault: Uuid, key: &str, size: i64) -> Result<Admission> {
    let (mut tx, payer) = access(app, device, vault, true).await?;
    lock_budget(&mut tx, payer).await?;
    release(&mut tx, payer, None).await?;
    let (active, fits): (bool, bool) = sql!(
        "SELECT writable_until IS NULL OR writable_until>clock_timestamp(),
        quota_bytes IS NULL OR quota_bytes-used_bytes-reserved_bytes >= $2
        FROM storage_accounts WHERE account_id=$1"
    )
    .bind(payer)
    .bind(size)
    .fetch_one(&mut tx)
    .await
    .map_err(unavailable)?;
    if !active {
        return Err(S::FORBIDDEN);
    }
    let existing:Option<(String,i64,Uuid)>=sql!(
        "SELECT status,size_bytes,upload_id FROM storage_objects WHERE vault_id=$1 AND object_key=$2")
        .bind(vault).bind(key).fetch_optional(&mut tx).await.map_err(unavailable)?;
    if let Some((status, old_size, id)) = existing {
        tx.commit().await.map_err(unavailable)?;
        return match (status.as_str(), old_size == size) {
            ("ready", true) => Ok(Admission::Ready(id)),
            ("pending", true) => Ok(Admission::Busy),
            _ => Err(S::CONFLICT),
        };
    }
    if !fits {
        tx.commit().await.map_err(unavailable)?;
        return Err(S::INSUFFICIENT_STORAGE);
    }
    let id: Uuid = sql!(
        "INSERT INTO storage_objects(vault_id,object_key,size_bytes,reservation_expires_at)
        VALUES ($1,$2,$3,clock_timestamp()+interval '2 minutes') RETURNING upload_id"
    )
    .bind(vault)
    .bind(key)
    .bind(size)
    .scalar(&mut tx)
    .await
    .map_err(unavailable)?;
    sql!("UPDATE storage_accounts SET reserved_bytes=reserved_bytes+$2 WHERE account_id=$1")
        .bind(payer)
        .bind(size)
        .execute(&mut tx)
        .await
        .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(Admission::Reserved(Reservation {
        payer,
        vault,
        id,
        size,
    }))
}

impl Reservation {
    async fn cancel(&self, app: &App) -> Result<()> {
        let mut tx = app.db.begin().await.map_err(unavailable)?;
        lock_budget(&mut tx, self.payer).await?;
        release(&mut tx, self.payer, Some(self.id)).await?;
        tx.commit().await.map_err(unavailable)
    }
    async fn complete(&self, app: &App, device: Uuid) -> Result<()> {
        let (mut tx, payer) = access(app, device, self.vault, true).await?;
        if payer != self.payer {
            return Err(S::CONFLICT);
        }
        lock_budget(&mut tx, payer).await?;
        let changed=sql!("UPDATE storage_objects SET status='ready',completed_at=clock_timestamp(),reservation_expires_at=NULL
            WHERE vault_id=$1 AND upload_id=$2 AND size_bytes=$3 AND status='pending' AND reservation_expires_at>clock_timestamp()")
            .bind(self.vault).bind(self.id).bind(self.size).execute(&mut tx).await.map_err(unavailable)?;
        if changed != 1 {
            return Err(S::CONFLICT);
        }
        let charged=sql!("UPDATE storage_accounts SET reserved_bytes=reserved_bytes-$2,used_bytes=used_bytes+$2
            WHERE account_id=$1 AND (writable_until IS NULL OR writable_until>clock_timestamp()) AND (quota_bytes IS NULL OR quota_bytes-used_bytes >= $2)")
            .bind(payer).bind(self.size).execute(&mut tx).await.map_err(unavailable)?;
        if charged != 1 {
            return Err(S::FORBIDDEN);
        }
        tx.commit().await.map_err(unavailable)
    }
}

pub(super) async fn upload(
    State(app): State<App>,
    Path((vault, key)): Path<(Uuid, String)>,
    headers: HeaderMap,
    body: Body,
) -> Result<S> {
    let lease = app.auth.lease(&app.db, &headers).await?;
    let key = decode(&key)?;
    let bytes = to_bytes(body, MAX_BYTES)
        .await
        .map_err(|_| S::PAYLOAD_TOO_LARGE)?;
    if bytes.is_empty() {
        return Err(S::BAD_REQUEST);
    }
    let size = bytes.len() as i64;
    let mut delay = 10;
    let reservation = loop {
        lease.check(&app.db).await?;
        match reserve(&app, lease.device, vault, &key, size).await? {
            Admission::Ready(id) => {
                app.storage.verify(id, size as u64).await?;
                return Ok(S::NO_CONTENT);
            }
            Admission::Busy if delay <= 640 => {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                delay *= 2;
            }
            Admission::Busy => return Err(S::SERVICE_UNAVAILABLE),
            Admission::Reserved(r) => break r,
        }
    };
    // No transaction or pool connection is held across storage I/O.
    let result = async {
        app.storage.create(reservation.id, bytes).await?;
        lease.check(&app.db).await?;
        reservation.complete(&app, lease.device).await
    }
    .await;
    if let Err(e) = result {
        // Safe after an ambiguous commit: only the same pending ID can be released.
        reservation.cancel(&app).await?;
        return Err(e);
    }
    Ok(S::CREATED)
}

pub(super) async fn download(
    State(app): State<App>,
    Path((vault, key)): Path<(Uuid, String)>,
    headers: HeaderMap,
) -> Result<Vec<u8>> {
    let device = app.device(&headers).await?;
    let key = decode(&key)?;
    let (mut tx, _) = access(&app, device, vault, false).await?;
    let (id, size): (Uuid, i64) = sql!(
        "SELECT upload_id,size_bytes FROM storage_objects
        WHERE vault_id=$1 AND object_key=$2 AND status='ready'"
    )
    .bind(vault)
    .bind(key)
    .fetch_optional(&mut tx)
    .await
    .map_err(unavailable)?
    .ok_or(S::NOT_FOUND)?;
    tx.commit().await.map_err(unavailable)?;
    if !(1..=MAX_BYTES as i64).contains(&size) {
        return Err(S::SERVICE_UNAVAILABLE);
    }
    app.storage.read(id, size as usize).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    prefix: String,
    cursor: Option<String>,
}

pub(super) async fn entries(
    State(app): State<App>,
    Path(vault): Path<Uuid>,
    headers: HeaderMap,
    Query(page): Query<Page>,
) -> Result<Json<Value>> {
    let device = app.device(&headers).await?;
    let prefix = page.prefix;
    if !matches!(prefix.as_str(), "objects/" | "packs/")
        && !prefix
            .strip_prefix("objects/")
            .and_then(|s| s.strip_suffix('/'))
            .is_some_and(|s| hex(s, 2))
    {
        return Err(S::BAD_REQUEST);
    }
    let scope = format!("{vault}:{prefix}:");
    let after = match page.cursor {
        None => String::new(),
        Some(c) => {
            let data = URL_SAFE_NO_PAD.decode(c).map_err(|_| S::BAD_REQUEST)?;
            std::str::from_utf8(&data)
                .ok()
                .and_then(|s| s.strip_prefix(&scope))
                .filter(|k| k.starts_with(&prefix) && valid(k))
                .ok_or(S::BAD_REQUEST)?
                .to_owned()
        }
    };
    let (mut tx, _) = access(&app, device, vault, false).await?;
    let mut rows: Vec<(String, i64, i64)> = sql!(
        "SELECT object_key,size_bytes,floor(extract(epoch FROM completed_at)*1000)::bigint
         FROM storage_objects WHERE vault_id=$1 AND status='ready' AND starts_with(object_key,$2)
         AND object_key COLLATE \"C\">$3 ORDER BY object_key COLLATE \"C\" LIMIT 101"
    )
    .bind(vault)
    .bind(prefix)
    .bind(after)
    .fetch_all(&mut tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    let next = (rows.len() > 100).then(|| URL_SAFE_NO_PAD.encode(format!("{scope}{}", rows[99].0)));
    rows.truncate(100);
    let entries: Vec<_> = rows.into_iter().map(|(key, size, modified)| {
        json!({"key":key, "size":size.to_string(), "modified":modified.to_string()})
    }).collect();
    Ok(Json(json!({"entries":entries,"nextCursor":next})))
}
