//! Process-local wakeups only. The HTTP snapshot remains authoritative.
use crate::db::sql;
use crate::{App, Result, unavailable, vaults::account};
use axum::{
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::broadcast,
    time::{MissedTickBehavior, interval, timeout},
};
use uuid::Uuid;

type Change = (Uuid, i64);
#[derive(Clone, Default)]
pub(super) struct Hub(Arc<Mutex<HashMap<Uuid, broadcast::Sender<Change>>>>);

impl Hub {
    fn listen(&self, user: Uuid) -> broadcast::Receiver<Change> {
        let mut channels = self.0.lock().unwrap();
        channels.retain(|_, tx| tx.receiver_count() > 0);
        channels
            .entry(user)
            .or_insert_with(|| broadcast::channel(128).0)
            .subscribe()
    }
    pub(super) fn notify(&self, user: Uuid, vault: Uuid, revision: i64) {
        if let Some(tx) = self.0.lock().unwrap().get(&user) {
            let _ = tx.send((vault, revision));
        }
    }
}

async fn identity(app: &App, device: Uuid) -> Result<Uuid> {
    let mut conn = app.db.acquire().await.map_err(unavailable)?;
    account(&mut conn, device).await
}

pub(super) async fn subscribe(
    State(app): State<App>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response> {
    if uri.query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let lease = app.auth.lease(&app.db, &headers).await?;
    let device = lease.device;
    let user = identity(&app, device).await?;
    // Subscribe before returning 101 so a subsequent HTTP refresh cannot miss a commit.
    let rx = app.events.listen(user);
    Ok(ws
        .max_frame_size(1024)
        .max_message_size(1024)
        .on_upgrade(move |socket| session(socket, app, user, lease, rx)))
}

async fn session(
    mut socket: WebSocket,
    app: App,
    user: Uuid,
    mut lease: crate::auth::Lease,
    mut rx: broadcast::Receiver<Change>,
) {
    let device = lease.device;
    let mut heartbeat = interval(Duration::from_secs(25));
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // A logout, rotation or revocation in this process is told at once
    // (`ended`); the recheck catches an access token running out.
    let mut recheck = interval(Duration::from_secs(30));
    recheck.set_missed_tick_behavior(MissedTickBehavior::Skip);
    recheck.tick().await;
    let mut awaiting = false;
    loop {
        let outgoing = tokio::select! {
            _ = lease.ended() => {
                if lease.check(&app.db).await.is_err() { break; }
                continue;
            },
            _ = recheck.tick(), if lease.persistent() => {
                if lease.check(&app.db).await.is_err() { break; }
                continue;
            },
            _ = heartbeat.tick() => {
                if awaiting || identity(&app, device).await != Ok(user) { break; }
                awaiting = true;
                Message::Ping(Default::default())
            },
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Pong(data))) if data.is_empty() => {
                    awaiting = false;
                    continue;
                },
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                _ => break,
            },
            event = rx.recv() => {
                // A lagging connection must reconnect and fetch a fresh snapshot.
                let Ok((vault, revision)) = event else { break };
                match can_receive(&app, user, device, vault).await {
                    Ok(true) => (),
                    Ok(false) => continue,
                    Err(_) => break,
                }
                let body = json!({
                    "type": "vault.changed", "vaultId": vault, "revision": revision.to_string()
                });
                Message::Text(body.to_string().into())
            }
        };
        if lease.check(&app.db).await.is_err()
            || !matches!(
                timeout(Duration::from_secs(5), socket.send(outgoing)).await,
                Ok(Ok(()))
            )
        {
            break;
        }
    }
    let _ = timeout(Duration::from_secs(1), socket.send(Message::Close(None))).await;
}

// A queued notification is not a grant. A missing account/device row disconnects
// this session; a missing membership suppresses only this vault's event.
async fn can_receive(app: &App, user: Uuid, device: Uuid, vault: Uuid) -> sqlx::Result<bool> {
    sql!(
        "SELECT EXISTS (
        SELECT FROM vault_members m JOIN vaults v ON v.id=m.vault_id
        WHERE m.vault_id=$1 AND m.account_id=a.id AND m.revoked_at IS NULL AND v.deleted_at IS NULL)
        FROM accounts a JOIN devices d ON d.account_id=a.id
        WHERE a.id=$2 AND d.id=$3 AND a.disabled_at IS NULL AND d.revoked_at IS NULL"
    )
    .bind(vault)
    .bind(user)
    .bind(device)
    .scalar(&app.db)
    .await
}
