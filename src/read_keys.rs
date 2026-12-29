//! Read keys: each lets one program read one vault, for as long as
//! nobody deletes it, and do nothing else.
//!
//! A key is no session. Only the handlers that call [`App::reader`]
//! take one (the vault's state, its records, its listing and its
//! download URLs); everywhere else [`App::device`] refuses it, whose
//! tokens never hold a `_`. The key reads as the account that made it:
//! that account disabled, no longer a member, or the vault gone, and the
//! key is no key (401).
//!
//! It also remembers the installation that made it, and ends when
//! another one removes that: signed out ([`end_of_device`]), or marked
//! removed from the vault ([`end_of_removed`]). Else a stolen device
//! would leave a way back in. Its own signing out ends nothing.
//!
//! Only its SHA-256 is kept; the key itself is never logged.
use crate::{
    App, Result,
    auth::{digest, random_token},
    db::{On, Tx, sql},
    unavailable,
    vaults::account,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode as S},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

const PREFIX: &str = "atr_";
/// Keys at once per vault.
const MAX_KEYS: i64 = 10;
/// Characters in a key's name.
const MAX_NAME: usize = 64;

/// Who reads a vault: a device signed in, or a read key (its digest).
pub(super) enum Reader {
    Device(Uuid),
    Key([u8; 32]),
}

impl Reader {
    /// The account it reads `vault` as, checked again in the
    /// transaction that reads; whether that account is a member is the
    /// caller's to check. A key good for another vault finds none here.
    pub async fn account<'a>(&self, on: impl Into<On<'a>>, vault: Uuid) -> Result<Uuid> {
        match self {
            Self::Device(device) => account(on, *device).await,
            Self::Key(hash) => {
                let key = find(on, hash).await?;
                if key.vault != vault {
                    return Err(S::NOT_FOUND);
                }
                Ok(key.account)
            }
        }
    }
}

impl App {
    /// The caller of a handler that only reads a vault: a device's
    /// session, or a read key.
    pub(super) async fn reader(&self, headers: &HeaderMap) -> Result<Reader> {
        let Some(hash) = presented(headers)? else {
            return Ok(Reader::Device(self.device(headers).await?));
        };
        if find(&self.db, &hash).await?.stale {
            sql!(
                "UPDATE vault_read_keys SET last_used_at=clock_timestamp() WHERE key_hash=$1
                AND (last_used_at IS NULL OR last_used_at<=clock_timestamp()-interval '1 hour')"
            )
            .bind(hash.as_slice())
            .execute(&self.db)
            .await
            .map_err(unavailable)?;
        }
        Ok(Reader::Key(hash))
    }
}

/// The digest of the read key the request carries; None when it carries
/// something else, 401 when what it carries only looks like one.
fn presented(headers: &HeaderMap) -> Result<Option<[u8; 32]>> {
    let mut values = headers.get_all("authorization").iter();
    let Some(key) = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|s| s.starts_with(PREFIX))
    else {
        return Ok(None);
    };
    let secret = &key[PREFIX.len()..];
    if values.next().is_some()
        || secret.len() != 64
        || !secret
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(S::UNAUTHORIZED);
    }
    Ok(Some(digest(key)))
}

struct Found {
    vault: Uuid,
    account: Uuid,
    /// Its last use was never written, or an hour ago.
    stale: bool,
}

/// The live key of this digest, else 401. The locks keep a
/// disabled account and a revoked device ordered with this request, as
/// a device's own; none on the key itself, whose last use may be written
/// meanwhile.
async fn find<'a>(on: impl Into<On<'a>>, hash: &[u8; 32]) -> Result<Found> {
    let (vault, account, stale): (Uuid, Uuid, bool) = sql!(
        "SELECT k.vault_id,k.account_id,
        k.last_used_at IS NULL OR k.last_used_at<=clock_timestamp()-interval '1 hour'
        FROM vault_read_keys k JOIN accounts a ON a.id=k.account_id
        JOIN devices d ON d.id=k.device_id
        JOIN vault_members m ON m.vault_id=k.vault_id AND m.account_id=k.account_id
        JOIN vaults v ON v.id=k.vault_id
        WHERE k.key_hash=$1 AND a.disabled_at IS NULL AND d.revoked_at IS NULL
        AND m.revoked_at IS NULL AND v.deleted_at IS NULL FOR SHARE OF a,d"
    )
    .bind(hash.as_slice())
    .fetch_optional(on)
    .await
    .map_err(unavailable)?
    .ok_or(S::UNAUTHORIZED)?;
    Ok(Found {
        vault,
        account,
        stale,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Create {
    name: String,
}

/// 1 to [`MAX_NAME`] characters, the space around them aside; else 400.
/// No NUL: PostgreSQL's text holds none.
fn named(name: &str) -> Result<&str> {
    let name = name.trim();
    if name.is_empty() || name.contains('\0') || name.chars().count() > MAX_NAME {
        return Err(S::BAD_REQUEST);
    }
    Ok(name)
}

/// A member's device makes a key for the vault: the one answer that
/// holds it.
pub(super) async fn create(
    State(app): State<App>,
    Path(vault): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Create>,
) -> Result<(S, Json<Value>)> {
    let device = app.device(&headers).await?;
    let name = named(&input.name)?;
    let key = format!("{PREFIX}{}", random_token()?);
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    let user = account(&mut tx, device).await?;
    // The vault's row is held: the keys counted next are all there are,
    // and a mark that removes this device (heads.rs) came before or waits.
    sql!(
        "SELECT v.id FROM vaults v JOIN vault_members m ON m.vault_id=v.id
        WHERE v.id=$1 AND m.account_id=$2 AND v.deleted_at IS NULL AND m.revoked_at IS NULL
        FOR NO KEY UPDATE OF v FOR SHARE OF m"
    )
    .bind(vault)
    .bind(user)
    .scalar_optional::<Uuid>(&mut tx)
    .await
    .map_err(unavailable)?
    .ok_or(S::NOT_FOUND)?;
    if removed(&mut tx, vault, device).await? {
        return Err(S::FORBIDDEN);
    }
    let count: i64 = sql!("SELECT count(*) FROM vault_read_keys WHERE vault_id=$1")
        .bind(vault)
        .scalar(&mut tx)
        .await
        .map_err(unavailable)?;
    if count >= MAX_KEYS {
        return Err(S::CONFLICT);
    }
    let (id, created): (Uuid, i64) = sql!(
        "INSERT INTO vault_read_keys(vault_id,account_id,device_id,key_hash,name)
        VALUES ($1,$2,$3,$4,$5)
        RETURNING id,floor(extract(epoch FROM created_at)*1000)::bigint"
    )
    .bind(vault)
    .bind(user)
    .bind(device)
    .bind(digest(&key).as_slice())
    .bind(name)
    .fetch_one(&mut tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok((
        S::CREATED,
        Json(json!({"id":id,"key":key,"name":name,"createdAt":created.to_string()})),
    ))
}

/// Whether the installation was taken off the vault: every vault device
/// it registered there bears a mark. One that joined again has a new one.
async fn removed(tx: &mut Tx, vault: Uuid, device: Uuid) -> Result<bool> {
    let (marked, live): (i64, i64) = sql!(
        "SELECT count(r.vault_id),count(*)-count(r.vault_id) FROM vault_heads h
        LEFT JOIN vault_removed_devices r
        ON r.vault_id=h.vault_id AND r.sync_device_id=h.sync_device_id
        WHERE h.vault_id=$1 AND h.device_id=$2"
    )
    .bind(vault)
    .bind(device)
    .fetch_one(tx)
    .await
    .map_err(unavailable)?;
    Ok(marked > 0 && live == 0)
}

/// Another device signed `device` out: every key it made ends, in the
/// transaction that holds its row (`devices::revoke`).
pub(super) async fn end_of_device(tx: &mut Tx, device: Uuid) -> Result<()> {
    sql!("DELETE FROM vault_read_keys WHERE device_id=$1")
        .bind(device)
        .execute(tx)
        .await
        .map(drop)
        .map_err(unavailable)
}

/// `by` marked the vault device `sync_id` removed: the keys to this vault
/// made by the installation that registered it end, unless that is `by`
/// itself. In the transaction that holds the vault's row (`heads::remove`).
pub(super) async fn end_of_removed(
    tx: &mut Tx,
    vault: Uuid,
    sync_id: &[u8; 16],
    by: Uuid,
) -> Result<()> {
    sql!(
        "DELETE FROM vault_read_keys WHERE vault_id=$1 AND device_id<>$3 AND device_id IN
        (SELECT device_id FROM vault_heads WHERE vault_id=$1 AND sync_device_id=$2)"
    )
    .bind(vault)
    .bind(sync_id.as_slice())
    .bind(by)
    .execute(tx)
    .await
    .map(drop)
    .map_err(unavailable)
}

/// The calling device, its account a member of the vault; else 401/404.
async fn member(app: &App, headers: &HeaderMap, vault: Uuid) -> Result<Uuid> {
    let device = app.device(headers).await?;
    let mut conn = app.db.acquire().await.map_err(unavailable)?;
    let user = account(&mut conn, device).await?;
    sql!(
        "SELECT v.id FROM vaults v JOIN vault_members m ON m.vault_id=v.id
        WHERE v.id=$1 AND m.account_id=$2 AND v.deleted_at IS NULL AND m.revoked_at IS NULL"
    )
    .bind(vault)
    .bind(user)
    .scalar_optional::<Uuid>(&mut conn)
    .await
    .map_err(unavailable)?
    .map(|_| device)
    .ok_or(S::NOT_FOUND)
}

pub(super) async fn list(
    State(app): State<App>,
    Path(vault): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    let current = member(&app, &headers, vault).await?;
    // Each key: its ID, its maker, its name, made and last used.
    type Listed = (Uuid, Uuid, String, i64, Option<i64>);
    let rows: Vec<Listed> = sql!(
        "SELECT id,device_id,name,floor(extract(epoch FROM created_at)*1000)::bigint,
        floor(extract(epoch FROM last_used_at)*1000)::bigint
        FROM vault_read_keys WHERE vault_id=$1 ORDER BY created_at,id"
    )
    .bind(vault)
    .fetch_all(&app.db)
    .await
    .map_err(unavailable)?;
    // No installation has a name here: the vault devices it registered do,
    // in their sealed records.
    let runs: Vec<(Uuid, String)> = sql!(
        "SELECT device_id,encode(sync_device_id,'hex') FROM vault_heads
        WHERE vault_id=$1 AND device_id IS NOT NULL ORDER BY sync_device_id"
    )
    .bind(vault)
    .fetch_all(&app.db)
    .await
    .map_err(unavailable)?;
    let keys: Vec<_> = rows
        .into_iter()
        .map(|(id, device, name, created, used)| {
            let sync: Vec<_> = runs
                .iter()
                .filter(|(d, _)| *d == device)
                .map(|(_, s)| s)
                .collect();
            json!({"id":id,"name":name,"createdAt":created.to_string(),
                "lastUsedAt":used.map(|ms| ms.to_string()),
                "device":{"id":device,"current":device==current,"syncDevices":sync}})
        })
        .collect();
    Ok(Json(json!({ "keys": keys })))
}

/// The key ends here; one that is not there is gone already.
pub(super) async fn delete(
    State(app): State<App>,
    Path((vault, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<S> {
    member(&app, &headers, vault).await?;
    sql!("DELETE FROM vault_read_keys WHERE id=$1 AND vault_id=$2")
        .bind(id)
        .bind(vault)
        .execute(&app.db)
        .await
        .map_err(unavailable)?;
    Ok(S::NO_CONTENT)
}
