//! Account installations, not the per-vault encrypted head writers.
use crate::db::sql;
use crate::{App, Result, unavailable};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
};
use serde_json::{Value, json};
use uuid::Uuid;

pub(super) async fn list(
    State(app): State<App>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    if uri.query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let current = app.device(&headers).await?;
    // Authenticate and select siblings in the same snapshot. An authorized
    // installation always sees itself, even without a storage entitlement.
    let rows: Vec<(Uuid, Uuid, i64)> = sql!(
        "SELECT a.id, d.id, floor(extract(epoch FROM d.created_at)*1000)::bigint
         FROM devices caller JOIN accounts a ON a.id=caller.account_id
         JOIN devices d ON d.account_id=a.id
         WHERE caller.id=$1 AND caller.revoked_at IS NULL
           AND a.disabled_at IS NULL AND d.revoked_at IS NULL
         ORDER BY (d.id=$1) DESC, d.created_at DESC, d.id"
    )
    .bind(current)
    .fetch_all(&app.db)
    .await
    .map_err(unavailable)?;
    let account = rows.first().ok_or(StatusCode::UNAUTHORIZED)?.0;
    // Which vault devices each installation runs: their sealed records
    // name them, for the client that can open them.
    let runs: Vec<(Uuid, String)> = sql!(
        "SELECT h.device_id, encode(h.sync_device_id,'hex') FROM vault_heads h
         JOIN devices d ON d.id=h.device_id
         WHERE d.account_id=$1 AND d.revoked_at IS NULL"
    )
    .bind(account)
    .fetch_all(&app.db)
    .await
    .map_err(unavailable)?;
    let devices: Vec<_> = rows
        .into_iter()
        .map(|(_, id, created)| {
            let sync: Vec<_> = runs
                .iter()
                .filter(|(d, _)| *d == id)
                .map(|(_, s)| s)
                .collect();
            json!({
                "deviceId":id, "createdAtMs":created.to_string(), "current":id==current,
                "syncDevices":sync
            })
        })
        .collect();
    Ok(Json(json!({"accountId":account,"devices":devices})))
}

/// Revokes an installation and the read keys it made, never its encrypted
/// heads, files or membership.
pub(super) async fn revoke(
    State(app): State<App>,
    axum::extract::Path(target): axum::extract::Path<Uuid>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<StatusCode> {
    if uri.query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let lease = app.auth.lease(&app.db, &headers).await?;
    let caller = lease.device;
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    // Lock both installations in UUID order. Two devices trying to revoke
    // each other must serialize and the loser must recheck its own status.
    let ids: Vec<Uuid> = sql!(
        "SELECT d.id FROM devices d JOIN accounts a ON a.id=d.account_id
         WHERE a.id=(SELECT account_id FROM devices WHERE id=$1)
           AND a.disabled_at IS NULL AND d.id IN ($1,$2)
           AND (d.id<>$1 OR d.revoked_at IS NULL)
         ORDER BY d.id FOR NO KEY UPDATE OF d FOR SHARE OF a"
    )
    .bind(caller)
    .bind(target)
    .scalars(&mut tx)
    .await
    .map_err(unavailable)?;
    lease.check_on(&mut tx).await?;
    if !ids.contains(&caller) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if caller == target {
        return Err(StatusCode::CONFLICT);
    }
    if !ids.contains(&target) {
        return Err(StatusCode::NOT_FOUND);
    }
    sql!("UPDATE devices SET revoked_at=statement_timestamp()
        WHERE id=$1 AND revoked_at IS NULL AND account_id=(SELECT account_id FROM devices WHERE id=$2)")
        .bind(target).bind(caller).execute(&mut tx).await.map_err(unavailable)?;
    sql!("DELETE FROM login_sessions WHERE device_id=$1")
        .bind(target)
        .execute(&mut tx)
        .await
        .map_err(unavailable)?;
    crate::push::drop_device(&mut tx, target).await?;
    crate::read_keys::end_of_device(&mut tx, target).await?;
    crate::auth::notify_ended(&mut tx, target)
        .await
        .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    // Also run on an idempotent retry if the first response was lost.
    app.auth.close_device(target)?;
    Ok(StatusCode::NO_CONTENT)
}
