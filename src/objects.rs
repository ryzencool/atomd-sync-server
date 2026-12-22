//! Objects: the server admits them, the devices move their bytes.
//!
//! `prepare` reserves room for each new object under a fresh,
//! server-made upload ID and hands out a short-lived URL to PUT it to;
//! `complete` checks what landed there and makes it ready; `download`
//! hands out a URL to GET a ready one. Only committed ready rows make a
//! file visible. No client paths reach the storage, and no bytes pass
//! through this server unless the storage is its own disk.
use super::{App, Result, unavailable, vaults::account};
use crate::{
    db::{Tx, sql},
    storage::{self, Storage},
};
use axum::{
    Json,
    body::{Body, to_bytes},
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode as S, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    time::{Duration, SystemTime},
};
use uuid::Uuid;

/// An object's largest size.
const MAX_BYTES: i64 = 8 << 20;
/// Objects in one prepare, complete or download.
const BATCH: usize = 512;
/// The JSON of a full batch fits.
pub(super) const BATCH_BODY: usize = 128 << 10;
/// Uploads measured at once by `complete`.
const MEASURE: usize = 16;

/// How long the URLs handed out stay valid.
#[derive(Clone, Copy)]
pub(super) struct Transfer {
    pub grant: Duration,
}

impl Transfer {
    pub const DEFAULT: Self = Self {
        grant: Duration::from_secs(15 * 60),
    };
    /// A reservation outlives the last URL for it by as long again: an
    /// upload begun just before its URL ran out may still land.
    fn reservation_secs(self) -> i64 {
        2 * self.grant.as_secs().max(1) as i64
    }
    /// How often expired reservations are given back.
    pub fn sweep_every(self) -> Duration {
        self.grant
            .clamp(Duration::from_secs(1), Duration::from_secs(60))
    }
}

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

/// 1 to [`BATCH`] distinct valid keys, else 400.
fn batch<'a>(keys: impl ExactSizeIterator<Item = &'a str>) -> Result<()> {
    if !(1..=BATCH).contains(&keys.len()) {
        return Err(S::BAD_REQUEST);
    }
    let mut seen = HashSet::new();
    for key in keys {
        if !valid(key) || !seen.insert(key) {
            return Err(S::BAD_REQUEST);
        }
    }
    Ok(())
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

// All transitions lock the billing account before touching its object rows.
async fn lock_budget(tx: &mut Tx, payer: Uuid) -> Result<()> {
    sql!("SELECT account_id FROM storage_accounts WHERE account_id=$1 FOR UPDATE")
        .bind(payer)
        .scalar::<Uuid>(tx)
        .await
        .map_err(unavailable)?;
    Ok(())
}

/// Gives back the reservations of `payer`'s uploads that ran out: the
/// uploads, whose bytes (if any landed) are the caller's to remove once
/// this commits.
async fn release(tx: &mut Tx, payer: Uuid) -> Result<Vec<Uuid>> {
    // The rows removed, then the sum of exactly those.
    let gone: Vec<(Uuid, i64)> = sql!(
        "DELETE FROM storage_objects
        WHERE status='pending' AND vault_id IN (SELECT id FROM vaults WHERE billing_account_id=$1)
        AND reservation_expires_at<=clock_timestamp()
        RETURNING upload_id,size_bytes"
    )
    .bind(payer)
    .fetch_all(&mut *tx)
    .await
    .map_err(unavailable)?;
    if !gone.is_empty() {
        sql!("UPDATE storage_accounts SET reserved_bytes=reserved_bytes-$2 WHERE account_id=$1")
            .bind(payer)
            .bind(gone.iter().map(|(_, size)| size).sum::<i64>())
            .execute(tx)
            .await
            .map_err(unavailable)?;
    }
    Ok(gone.into_iter().map(|(id, _)| id).collect())
}

/// Removes what released uploads left, after the response.
fn forget(app: &App, ids: Vec<Uuid>) {
    if !ids.is_empty() {
        let storage = app.storage.clone();
        tokio::spawn(async move { storage.remove(&ids).await });
    }
}

/// Gives back every reservation that ran out and removes what its upload
/// left; on disk, partial files a crash left too. Runs every
/// [`Transfer::sweep_every`]; each account under its budget lock, as
/// every other transition.
pub(super) async fn sweep(app: &App) {
    let payers: Vec<Uuid> = match sql!(
        "SELECT DISTINCT v.billing_account_id FROM storage_objects o JOIN vaults v ON v.id=o.vault_id
         WHERE o.status='pending' AND o.reservation_expires_at<=clock_timestamp()"
    )
    .scalars(&app.db)
    .await
    {
        Ok(payers) => payers,
        Err(_) => return,
    };
    for payer in payers {
        let released = async {
            let mut tx = app.db.begin().await.map_err(unavailable)?;
            lock_budget(&mut tx, payer).await?;
            let ids = release(&mut tx, payer).await?;
            tx.commit().await.map_err(unavailable)?;
            Ok::<_, S>(ids)
        }
        .await;
        if let Ok(ids) = released {
            app.storage.remove(&ids).await;
        }
    }
    app.storage
        .sweep_partial(Duration::from_secs(app.transfer.reservation_secs() as u64))
        .await;
}

/// A decimal string of 1 to 8 MiB: 400 when not a size, 413 when larger.
fn size(text: &str) -> Result<i64> {
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(S::BAD_REQUEST);
    }
    match text.parse::<u64>() {
        Ok(0) | Err(_) => Err(S::BAD_REQUEST),
        Ok(n) if n > MAX_BYTES as u64 => Err(S::PAYLOAD_TOO_LARGE),
        Ok(n) => Ok(n as i64),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepare {
    objects: Vec<Wanted>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wanted {
    key: String,
    size: String,
}

enum Admission {
    /// Ready already: nothing to send.
    Existing,
    /// Send it to this upload (a new one, or one under way).
    Upload(Uuid),
    /// Another size under this key (409), or no room (507).
    Refused(u16),
}

pub(super) async fn prepare(
    State(app): State<App>,
    Path(vault): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Prepare>,
) -> Result<Json<Value>> {
    let device = app.device(&headers).await?;
    batch(input.objects.iter().map(|o| o.key.as_str()))?;
    let wanted = input
        .objects
        .into_iter()
        .map(|o| Ok((size(&o.size)?, o.key)))
        .collect::<Result<Vec<_>>>()?;
    let (mut tx, payer) = access(&app, device, vault, true).await?;
    lock_budget(&mut tx, payer).await?;
    let released = release(&mut tx, payer).await?;
    let active: bool = sql!(
        "SELECT writable_until IS NULL OR writable_until>clock_timestamp()
        FROM storage_accounts WHERE account_id=$1"
    )
    .bind(payer)
    .scalar(&mut tx)
    .await
    .map_err(unavailable)?;
    if !active {
        tx.commit().await.map_err(unavailable)?;
        forget(&app, released);
        return Err(S::FORBIDDEN);
    }
    let life = app.transfer.reservation_secs();
    let mut admitted = Vec::with_capacity(wanted.len());
    for (size, key) in wanted {
        let existing: Option<(String, i64, Uuid)> = sql!(
            "SELECT status,size_bytes,upload_id FROM storage_objects WHERE vault_id=$1 AND object_key=$2"
        )
        .bind(vault)
        .bind(&key)
        .fetch_optional(&mut tx)
        .await
        .map_err(unavailable)?;
        let admission = match existing {
            Some((status, old, _)) if old == size && status == "ready" => Admission::Existing,
            // Under way: the same upload again, its reservation extended.
            // Whichever copy lands first stays; the storage refuses the rest.
            Some((status, old, id)) if old == size && status == "pending" => {
                sql!(
                    "UPDATE storage_objects SET reservation_expires_at=clock_timestamp()+$2*interval '1 second'
                    WHERE upload_id=$1"
                )
                .bind(id)
                .bind(life)
                .execute(&mut tx)
                .await
                .map_err(unavailable)?;
                Admission::Upload(id)
            }
            Some(_) => Admission::Refused(409),
            None => {
                let fits = sql!(
                    "UPDATE storage_accounts SET reserved_bytes=reserved_bytes+$2 WHERE account_id=$1
                    AND (quota_bytes IS NULL OR quota_bytes-used_bytes-reserved_bytes >= $2)"
                )
                .bind(payer)
                .bind(size)
                .execute(&mut tx)
                .await
                .map_err(unavailable)?;
                if fits == 1 {
                    let id: Uuid = sql!(
                        "INSERT INTO storage_objects(vault_id,object_key,size_bytes,reservation_expires_at)
                        VALUES ($1,$2,$3,clock_timestamp()+$4*interval '1 second') RETURNING upload_id"
                    )
                    .bind(vault)
                    .bind(&key)
                    .bind(size)
                    .bind(life)
                    .scalar(&mut tx)
                    .await
                    .map_err(unavailable)?;
                    Admission::Upload(id)
                } else {
                    Admission::Refused(507)
                }
            }
        };
        admitted.push((key, size, admission));
    }
    tx.commit().await.map_err(unavailable)?;
    forget(&app, released);
    let until = SystemTime::now() + app.transfer.grant;
    let objects: Vec<Value> = admitted
        .into_iter()
        .map(|(key, size, admission)| match admission {
            Admission::Existing => json!({"key": key, "result": "existing"}),
            Admission::Upload(id) => {
                let upload = app.storage.upload(id, size as u64, until);
                let headers: serde_json::Map<String, Value> = upload
                    .headers
                    .into_iter()
                    .map(|(name, value)| (name, Value::String(value)))
                    .collect();
                json!({"key": key, "result": "upload", "uploadId": id, "url": upload.url,
                    "method": "PUT", "headers": headers,
                    "expiresAt": storage::ms(until).to_string()})
            }
            Admission::Refused(status) => json!({"key": key, "result": "refused", "error": status}),
        })
        .collect();
    Ok(Json(json!({ "objects": objects })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Complete {
    uploads: Vec<Done>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Done {
    key: String,
    upload_id: Uuid,
}

/// What `complete` makes of one upload.
#[derive(Clone, Copy)]
enum Outcome {
    Ready,
    /// Pending and live: its bytes to measure, at this size.
    Measure(i64),
    /// Landed whole: to make ready.
    Landed(i64),
    /// 404: no such upload under way (ran out, never was); 409: nothing
    /// landed, or another size (removed); 507: no room left for it.
    Failed(u16),
}

pub(super) async fn complete(
    State(app): State<App>,
    Path(vault): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Complete>,
) -> Result<Json<Value>> {
    let device = app.device(&headers).await?;
    batch(input.uploads.iter().map(|u| u.key.as_str()))?;
    // What each upload is, read in a short transaction.
    let (mut tx, _) = access(&app, device, vault, true).await?;
    let mut outcomes = Vec::with_capacity(input.uploads.len());
    for done in &input.uploads {
        let row: Option<(String, i64, bool)> = sql!(
            "SELECT status,size_bytes,coalesce(reservation_expires_at>clock_timestamp(),false)
            FROM storage_objects WHERE vault_id=$1 AND object_key=$2 AND upload_id=$3"
        )
        .bind(vault)
        .bind(&done.key)
        .bind(done.upload_id)
        .fetch_optional(&mut tx)
        .await
        .map_err(unavailable)?;
        outcomes.push(match row {
            Some((status, _, _)) if status == "ready" => Outcome::Ready,
            Some((status, size, true)) if status == "pending" => Outcome::Measure(size),
            _ => Outcome::Failed(404),
        });
    }
    tx.commit().await.map_err(unavailable)?;
    // Measured with no transaction open, a few at once.
    let mut wrong = Vec::new();
    let mut versions: Vec<Option<String>> = vec![None; outcomes.len()];
    let pending: Vec<usize> = (0..outcomes.len())
        .filter(|&i| matches!(outcomes[i], Outcome::Measure(_)))
        .collect();
    for chunk in pending.chunks(MEASURE) {
        let mut set = tokio::task::JoinSet::new();
        for &i in chunk {
            let storage = app.storage.clone();
            let id = input.uploads[i].upload_id;
            set.spawn(async move { (i, storage.landed(id).await) });
        }
        while let Some(joined) = set.join_next().await {
            let (i, measured) = joined.map_err(|_| S::SERVICE_UNAVAILABLE)?;
            let Outcome::Measure(size) = outcomes[i] else {
                unreachable!()
            };
            outcomes[i] = match measured? {
                Some(landed) if landed.size == size as u64 => {
                    versions[i] = landed.version;
                    Outcome::Landed(size)
                }
                None => Outcome::Failed(409),
                // Never ready: removed, so the next copy may land.
                Some(_) => {
                    wrong.push(input.uploads[i].upload_id);
                    Outcome::Failed(409)
                }
            };
        }
    }
    app.storage.remove(&wrong).await;
    if outcomes.iter().any(|o| matches!(o, Outcome::Landed(_))) {
        let (mut tx, payer) = access(&app, device, vault, true).await?;
        lock_budget(&mut tx, payer).await?;
        for (i, done) in input.uploads.iter().enumerate() {
            let Outcome::Landed(size) = outcomes[i] else {
                continue;
            };
            // Under the budget lock, only another complete of the same
            // upload can have changed it since: then it is ready.
            let state: Option<(String, bool)> = sql!(
                "SELECT status,coalesce(reservation_expires_at>clock_timestamp(),false)
                FROM storage_objects WHERE vault_id=$1 AND upload_id=$2"
            )
            .bind(vault)
            .bind(done.upload_id)
            .fetch_optional(&mut tx)
            .await
            .map_err(unavailable)?;
            outcomes[i] = match state {
                Some((status, _)) if status == "ready" => Outcome::Ready,
                Some((status, true)) if status == "pending" => {
                    let charged = sql!(
                        "UPDATE storage_accounts SET reserved_bytes=reserved_bytes-$2,used_bytes=used_bytes+$2
                        WHERE account_id=$1 AND (writable_until IS NULL OR writable_until>clock_timestamp())
                        AND (quota_bytes IS NULL OR quota_bytes-used_bytes >= $2)"
                    )
                    .bind(payer)
                    .bind(size)
                    .execute(&mut tx)
                    .await
                    .map_err(unavailable)?;
                    if charged == 1 {
                        sql!(
                            "UPDATE storage_objects SET status='ready',completed_at=clock_timestamp(),
                            reservation_expires_at=NULL,version_id=$3
                            WHERE vault_id=$1 AND upload_id=$2 AND status='pending'"
                        )
                        .bind(vault)
                        .bind(done.upload_id)
                        .bind(versions[i].take())
                        .execute(&mut tx)
                        .await
                        .map_err(unavailable)?;
                        Outcome::Ready
                    } else {
                        let writable: bool = sql!(
                            "SELECT writable_until IS NULL OR writable_until>clock_timestamp()
                            FROM storage_accounts WHERE account_id=$1"
                        )
                        .bind(payer)
                        .scalar(&mut tx)
                        .await
                        .map_err(unavailable)?;
                        if !writable {
                            // Nothing of this request is committed.
                            return Err(S::FORBIDDEN);
                        }
                        Outcome::Failed(507)
                    }
                }
                _ => Outcome::Failed(404),
            };
        }
        tx.commit().await.map_err(unavailable)?;
    }
    let uploads: Vec<Value> = input
        .uploads
        .iter()
        .zip(outcomes)
        .map(|(done, outcome)| match outcome {
            Outcome::Ready => json!({"key": done.key, "result": "ready"}),
            Outcome::Failed(status) => {
                json!({"key": done.key, "result": "failed", "error": status})
            }
            Outcome::Measure(_) | Outcome::Landed(_) => unreachable!(),
        })
        .collect();
    Ok(Json(json!({ "uploads": uploads })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Download {
    keys: Vec<String>,
}

pub(super) async fn download(
    State(app): State<App>,
    Path(vault): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Download>,
) -> Result<Json<Value>> {
    let device = app.device(&headers).await?;
    batch(input.keys.iter().map(String::as_str))?;
    let (mut tx, _) = access(&app, device, vault, false).await?;
    let mut found = Vec::with_capacity(input.keys.len());
    for key in &input.keys {
        let row: Option<(Uuid, i64, Option<String>)> = sql!(
            "SELECT upload_id,size_bytes,version_id FROM storage_objects
            WHERE vault_id=$1 AND object_key=$2 AND status='ready'"
        )
        .bind(vault)
        .bind(key)
        .fetch_optional(&mut tx)
        .await
        .map_err(unavailable)?;
        if row
            .as_ref()
            .is_some_and(|(_, size, _)| !(1..=MAX_BYTES).contains(size))
        {
            return Err(S::SERVICE_UNAVAILABLE);
        }
        found.push(row);
    }
    tx.commit().await.map_err(unavailable)?;
    let until = SystemTime::now() + app.transfer.grant;
    let objects: Vec<Value> = input
        .keys
        .into_iter()
        .zip(found)
        .map(|(key, row)| match row {
            Some((id, size, version)) => json!({"key": key, "result": "found",
                "url": app.storage.download(id, size as u64, version.as_deref(), until),
                "size": size.to_string(), "expiresAt": storage::ms(until).to_string()}),
            None => json!({"key": key, "result": "missing"}),
        })
        .collect();
    Ok(Json(json!({ "objects": objects })))
}

/// The disk's blob a valid token of this kind names; 404 when the
/// storage is a bucket, 403 for anything else (as a bucket refuses a bad
/// or expired signature).
fn blob(
    app: &App,
    token: &str,
    write: bool,
) -> Result<(std::sync::Arc<storage::Disk>, storage::Token)> {
    let Storage::Disk(disk) = &app.storage else {
        return Err(S::NOT_FOUND);
    };
    let token = disk.token(token).ok_or(S::FORBIDDEN)?;
    if token.write != write || token.until <= storage::ms(SystemTime::now()) {
        return Err(S::FORBIDDEN);
    }
    Ok((disk.clone(), token))
}

/// `GET /v1/blobs/{token}`: no session, the token is the grant.
pub(super) async fn blob_get(
    State(app): State<App>,
    Path(token): Path<String>,
) -> Result<Response> {
    let (disk, token) = blob(&app, &token, false)?;
    let data = disk.read(token.id, token.size).await?.ok_or(S::NOT_FOUND)?;
    let mut response = data.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok(response)
}

/// `PUT /v1/blobs/{token}`: exactly the token's length, once.
pub(super) async fn blob_put(
    State(app): State<App>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<S> {
    let (disk, token) = blob(&app, &token, true)?;
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .ok_or(S::LENGTH_REQUIRED)?
        .to_str()
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or(S::BAD_REQUEST)?;
    if declared != token.size {
        return Err(S::BAD_REQUEST);
    }
    let bytes = to_bytes(body, token.size as usize)
        .await
        .map_err(|_| S::BAD_REQUEST)?;
    if bytes.len() as u64 != token.size {
        return Err(S::BAD_REQUEST);
    }
    if disk.write(token.id, bytes).await? {
        Ok(S::CREATED)
    } else {
        Err(S::PRECONDITION_FAILED)
    }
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
