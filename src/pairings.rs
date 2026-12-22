//! Adding a device to a vault: a relay for the end-to-end sealed messages
//! of `atomd_sync::pair`. The server only passes them on: the code the
//! user types never reaches it, and one wrong guess ends a pairing.
//!
//! `PUT  /v1/vaults/{v}/pairings/{id}`         the new device's hello
//! `GET  /v1/vaults/{v}/pairings`              hellos not answered (other devices')
//! `PUT  /v1/vaults/{v}/pairings/{id}/answer`  an old device's answer, once
//! `GET  /v1/vaults/{v}/pairings/{id}/answer`  the new device reads it
//! `PUT  /v1/vaults/{v}/pairings/{id}/done`    the new device's outcome, once
//! `GET  /v1/vaults/{v}/pairings/{id}/done`    the answering device reads it
//! `DELETE /v1/vaults/{v}/pairings/{id}`       either ends it
use crate::db::{Tx, sql};
use crate::{App, Result, unavailable, vaults::account};
use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use uuid::Uuid;

/// A pairing still open: each lives ten minutes.
macro_rules! live {
    () => {
        "created_at > now() - interval '10 minutes'"
    };
}
/// Hellos at once per vault: a few devices being added, not a flood.
const MAX_LIVE: i64 = 5;

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sized(body: &Bytes, max: usize) -> Result<()> {
    if body.is_empty() || body.len() > max {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

/// The calling device, its account a member of `vault`, and a
/// transaction to go on in. The device is found first, outside it: SQLite
/// has one connection, and the transaction holds it.
async fn member(app: &App, headers: &HeaderMap, vault: Uuid) -> Result<(Tx, Uuid)> {
    let device = app.device(headers).await?;
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    let user = account(&mut tx, device).await?;
    let ok: bool = sql!(
        "SELECT EXISTS (SELECT FROM vault_members m JOIN vaults v ON v.id=m.vault_id
         WHERE m.vault_id=$1 AND m.account_id=$2 AND m.revoked_at IS NULL AND v.deleted_at IS NULL)"
    )
    .bind(vault)
    .bind(user)
    .scalar(&mut tx)
    .await
    .map_err(unavailable)?;
    if ok {
        Ok((tx, device))
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}

pub(super) async fn open(
    State(app): State<App>,
    headers: HeaderMap,
    Path((vault, id)): Path<(Uuid, String)>,
    body: Bytes,
) -> Result<StatusCode> {
    if !valid_id(&id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    sized(&body, 1024)?;
    let (mut tx, device) = member(&app, &headers, vault).await?;
    // Serialize hellos per vault so the cap holds (SQLite's transactions
    // take turns already).
    if let Some(conn) = tx.pg() {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1::text))")
            .bind(vault)
            .execute(conn)
            .await
            .map_err(unavailable)?;
    }
    // Gone ones, and this device's earlier ones (it shows one code at a time).
    sql!(concat!(
        "DELETE FROM vault_pairings WHERE vault_id=$1 AND (NOT (",
        live!(),
        ") OR device_id=$2)"
    ))
    .bind(vault)
    .bind(device)
    .execute(&mut tx)
    .await
    .map_err(unavailable)?;
    let live: i64 = sql!(concat!(
        "SELECT count(*) FROM vault_pairings WHERE vault_id=$1 AND ",
        live!()
    ))
    .bind(vault)
    .scalar(&mut tx)
    .await
    .map_err(unavailable)?;
    if live >= MAX_LIVE {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let made = sql!(
        "INSERT INTO vault_pairings(vault_id,id,device_id,hello) VALUES($1,$2,$3,$4)
         ON CONFLICT DO NOTHING"
    )
    .bind(vault)
    .bind(&id)
    .bind(device)
    .bind(body.as_ref())
    .execute(&mut tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    if made == 1 {
        Ok(StatusCode::CREATED)
    } else {
        Err(StatusCode::CONFLICT)
    }
}

pub(super) async fn waiting(
    State(app): State<App>,
    headers: HeaderMap,
    Path(vault): Path<Uuid>,
) -> Result<Json<Value>> {
    let (mut tx, device) = member(&app, &headers, vault).await?;
    let rows: Vec<(String, Vec<u8>)> = sql!(concat!(
        "SELECT id, hello FROM vault_pairings
         WHERE vault_id=$1 AND device_id<>$2 AND answer IS NULL AND ",
        live!(),
        " ORDER BY created_at DESC LIMIT $3"
    ))
    .bind(vault)
    .bind(device)
    .bind(MAX_LIVE)
    .fetch_all(&mut tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    let list: Vec<_> = rows
        .into_iter()
        .map(|(id, hello)| json!({"id": id, "hello": STANDARD.encode(hello)}))
        .collect();
    Ok(Json(json!({"pairings": list})))
}

pub(super) async fn answer(
    State(app): State<App>,
    headers: HeaderMap,
    Path((vault, id)): Path<(Uuid, String)>,
    body: Bytes,
) -> Result<StatusCode> {
    sized(&body, 4096)?;
    let (mut tx, device) = member(&app, &headers, vault).await?;
    // Once, by another device than the one being added, while it waits.
    let n = sql!(concat!(
        "UPDATE vault_pairings SET answer=$3, answered_by=$4
         WHERE vault_id=$1 AND id=$2 AND answer IS NULL AND device_id<>$4 AND ",
        live!()
    ))
    .bind(vault)
    .bind(&id)
    .bind(body.as_ref())
    .bind(device)
    .execute(&mut tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    if n == 1 {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::CONFLICT)
    }
}

pub(super) async fn answer_of(
    State(app): State<App>,
    headers: HeaderMap,
    Path((vault, id)): Path<(Uuid, String)>,
) -> Result<Vec<u8>> {
    let (mut tx, device) = member(&app, &headers, vault).await?;
    let found: Option<Option<Vec<u8>>> =
        sql!("SELECT answer FROM vault_pairings WHERE vault_id=$1 AND id=$2 AND device_id=$3")
            .bind(vault)
            .bind(&id)
            .bind(device)
            .scalar_optional(&mut tx)
            .await
            .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    match found {
        None => Err(StatusCode::GONE),
        Some(None) => Err(StatusCode::NOT_FOUND),
        Some(Some(answer)) => Ok(answer),
    }
}

pub(super) async fn finish(
    State(app): State<App>,
    headers: HeaderMap,
    Path((vault, id)): Path<(Uuid, String)>,
    body: Bytes,
) -> Result<StatusCode> {
    sized(&body, 1024)?;
    let (mut tx, device) = member(&app, &headers, vault).await?;
    let n = sql!(
        "UPDATE vault_pairings SET done=$3
         WHERE vault_id=$1 AND id=$2 AND device_id=$4 AND answer IS NOT NULL AND done IS NULL"
    )
    .bind(vault)
    .bind(&id)
    .bind(body.as_ref())
    .bind(device)
    .execute(&mut tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    if n == 1 {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::CONFLICT)
    }
}

pub(super) async fn finish_of(
    State(app): State<App>,
    headers: HeaderMap,
    Path((vault, id)): Path<(Uuid, String)>,
) -> Result<Vec<u8>> {
    let (mut tx, device) = member(&app, &headers, vault).await?;
    let found: Option<Option<Vec<u8>>> =
        sql!("SELECT done FROM vault_pairings WHERE vault_id=$1 AND id=$2 AND answered_by=$3")
            .bind(vault)
            .bind(&id)
            .bind(device)
            .scalar_optional(&mut tx)
            .await
            .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    match found {
        None => Err(StatusCode::GONE),
        Some(None) => Err(StatusCode::NOT_FOUND),
        Some(Some(done)) => Ok(done),
    }
}

pub(super) async fn close(
    State(app): State<App>,
    headers: HeaderMap,
    Path((vault, id)): Path<(Uuid, String)>,
) -> Result<StatusCode> {
    let (mut tx, device) = member(&app, &headers, vault).await?;
    sql!(
        "DELETE FROM vault_pairings WHERE vault_id=$1 AND id=$2 AND (device_id=$3 OR answered_by=$3)"
    )
    .bind(vault)
    .bind(&id)
    .bind(device)
    .execute(&mut tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}
