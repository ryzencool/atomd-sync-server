//! Sign-in. A one-time code (a server of one's own), a Dino ID access token
//! (atomd Sync), or a local test adapter proves who signs in; the service
//! then issues its own installation session.
use crate::db::{Db, On, Tx, sql};
use crate::{App, Result, oidc::Verified, unavailable};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode as S, Uri},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex};
use tokio::sync::{broadcast, watch};
use uuid::Uuid;

type Key = [u8; 32];

struct Binding {
    issuer: String,
    subject: String,
    device: Uuid,
}
impl Binding {
    fn fingerprint(&self) -> Key {
        digest(&json!([self.issuer, self.subject, self.device]).to_string())
    }
}

// Fixed test tokens never enter the persistent credential namespace.
struct Entry {
    device: Uuid,
    closed: watch::Sender<()>,
}
enum Proof {
    Fixed(watch::Receiver<()>),
    /// The session's access digest; told when a session of its device ends.
    Session(Key, broadcast::Receiver<Uuid>),
}
pub(super) struct Lease {
    pub device: Uuid,
    proof: Proof,
}
impl Lease {
    pub fn persistent(&self) -> bool {
        matches!(self.proof, Proof::Session(..))
    }
    /// Resolves when this lease may have ended (a logout, a rotation or a
    /// revocation on its device): `check` tells whether it did.
    pub async fn ended(&mut self) {
        let device = self.device;
        match &mut self.proof {
            Proof::Fixed(rx) => {
                let _ = rx.changed().await;
            }
            Proof::Session(_, rx) => loop {
                match rx.recv().await {
                    // Nil: anything may have ended (the listener reconnected).
                    Ok(ended) if ended == device || ended.is_nil() => return,
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(_)) => return,
                    Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
                }
            },
        }
    }
    pub async fn check(&self, db: &Db) -> Result<()> {
        if !self.persistent() {
            return self.check_fixed();
        }
        let mut conn = db.acquire().await.map_err(unavailable)?;
        self.check_on(&mut conn).await
    }
    fn check_fixed(&self) -> Result<()> {
        match &self.proof {
            Proof::Fixed(rx) if rx.has_changed().is_ok() => Ok(()),
            _ => Err(S::UNAUTHORIZED),
        }
    }
    pub async fn check_on<'a>(&self, on: impl Into<On<'a>>) -> Result<()> {
        let Proof::Session(key, _) = &self.proof else {
            return self.check_fixed();
        };
        sql!(
            "SELECT 1 FROM login_sessions WHERE access_hash=$1 AND device_id=$2
            AND access_until>clock_timestamp() FOR SHARE"
        )
        .bind(key.as_slice())
        .bind(self.device)
        .scalar_optional::<i32>(on)
        .await
        .map_err(unavailable)?
        .map(|_| ())
        .ok_or(S::UNAUTHORIZED)
    }
}

pub(super) struct Auth {
    grants: Option<HashMap<Key, Binding>>,
    oidc: Option<Dino>,
    codes: Option<Codes>,
    sessions: Mutex<HashMap<Key, Entry>>,
    ended: broadcast::Sender<Uuid>,
}

/// Sign-in by one-time code: a server of one's own. `quota` is the storage
/// each new account gets; None, no limit.
pub(super) struct Codes {
    pub quota: Option<i64>,
}

/// How a device signs in, as `/v1/info` tells clients.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Method {
    Code,
    Dino,
    Test,
}

/// Dino ID sign-in: the issuer's access token provisions the account on first
/// use, with storage as `quota` says.
pub(super) struct Dino {
    pub issuer: crate::oidc::Issuer,
    pub quota: Quota,
}

/// Where a Dino ID account's storage comes from.
pub(super) enum Quota {
    /// Each new account gets so many bytes (None: no storage of its
    /// own): Dino ID without billing, as in development.
    Fixed(Option<i64>),
    /// Only from the account's entitlements in Dino ID (atomd Sync).
    Billing(std::sync::Arc<crate::billing::Billing>),
}
pub(super) fn digest(value: &str) -> Key {
    Sha256::digest(value.as_bytes()).into()
}
fn bearer(headers: &HeaderMap) -> Result<Key> {
    bearer_token(headers).map(digest)
}
fn bearer_token(headers: &HeaderMap) -> Result<&str> {
    let mut values = headers.get_all("authorization").iter();
    let token = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(S::UNAUTHORIZED)?;
    if values.next().is_some()
        || token.is_empty()
        || token.len() > 64
        || !token.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(S::UNAUTHORIZED);
    }
    Ok(token)
}
fn valid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
impl Auth {
    pub fn configured(
        tokens: Option<String>,
        grants: Option<String>,
        oidc: Option<Dino>,
    ) -> std::result::Result<Self, &'static str> {
        const BAD: &str = "expected exactly one valid local credential source";
        match (tokens, grants, oidc) {
            (None, None, Some(dino)) => Ok(Self::dino(dino)),
            (Some(raw), None, None) => {
                let items: Vec<(String, Uuid)> = serde_json::from_str(&raw).map_err(|_| BAD)?;
                if items.is_empty() || items.iter().any(|(s, _)| !valid(s)) {
                    return Err(BAD);
                }
                let n = items.len();
                let auth = Self::fixed(items);
                if auth.sessions.lock().unwrap().len() != n {
                    return Err(BAD);
                }
                Ok(auth)
            }
            (None, Some(raw), None) => {
                let items: Vec<(String, String, String, Uuid)> =
                    serde_json::from_str(&raw).map_err(|_| BAD)?;
                let mut entries = HashMap::new();
                for (code, issuer, subject, device) in items {
                    if !valid(&code)
                        || issuer.trim().is_empty()
                        || subject.trim().is_empty()
                        || entries
                            .insert(
                                digest(&code),
                                Binding {
                                    issuer,
                                    subject,
                                    device,
                                },
                            )
                            .is_some()
                    {
                        return Err(BAD);
                    }
                }
                if entries.is_empty() {
                    return Err(BAD);
                }
                Ok(Self {
                    grants: Some(entries),
                    ..Self::empty()
                })
            }
            _ => Err(BAD),
        }
    }
    fn empty() -> Self {
        Self {
            grants: None,
            oidc: None,
            codes: None,
            sessions: Mutex::default(),
            ended: broadcast::channel(64).0,
        }
    }
    pub fn codes(codes: Codes) -> Self {
        Self {
            codes: Some(codes),
            ..Self::empty()
        }
    }
    pub fn dino(dino: Dino) -> Self {
        Self {
            oidc: Some(dino),
            ..Self::empty()
        }
    }
    /// Storage from Dino ID entitlements, when it is on.
    pub fn billing(&self) -> Option<&std::sync::Arc<crate::billing::Billing>> {
        match &self.oidc.as_ref()?.quota {
            Quota::Billing(billing) => Some(billing),
            Quota::Fixed(_) => None,
        }
    }
    pub fn method(&self) -> Method {
        if self.codes.is_some() {
            Method::Code
        } else if self.oidc.is_some() {
            Method::Dino
        } else {
            Method::Test
        }
    }
    pub fn fixed(items: Vec<(String, Uuid)>) -> Self {
        Self {
            sessions: Mutex::new(
                items
                    .into_iter()
                    .map(|(token, id)| {
                        (
                            digest(&token),
                            Entry {
                                device: id,
                                closed: watch::channel(()).0,
                            },
                        )
                    })
                    .collect(),
            ),
            ..Self::empty()
        }
    }
    /// Sessions live in the database (codes, grants or Dino ID), not in memory.
    fn persistent(&self) -> bool {
        self.grants.is_some() || self.oidc.is_some() || self.codes.is_some()
    }
    pub fn close_device(&self, device: Uuid) -> Result<()> {
        self.sessions
            .lock()
            .map_err(|_| S::SERVICE_UNAVAILABLE)?
            .retain(|_, entry| entry.device != device);
        self.ended(device);
        Ok(())
    }
    /// A session of `device` ended or changed: this process's event
    /// streams of it check theirs at once. Other instances hear it from
    /// PostgreSQL ([`notify_ended`], [`Self::listen`]).
    pub fn ended(&self, device: Uuid) {
        let _ = self.ended.send(device);
    }

    /// Hears the sessions other instances end (`notify_ended`) for as long
    /// as the server runs. After the listening connection drops, every
    /// stream checks its session once: what was said meanwhile is lost.
    /// SQLite has one process: nothing to hear.
    pub fn listen(&self, db: &Db) {
        let Db::Pg(db) = db else {
            return;
        };
        if !self.persistent() {
            return;
        }
        // A connection of its own, held for good: never one of the requests'.
        let own = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy_with((*db.connect_options()).clone());
        let ended = self.ended.clone();
        tokio::spawn(async move {
            loop {
                let mut listener = match sqlx::postgres::PgListener::connect_with(&own).await {
                    Ok(listener) => listener,
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        continue;
                    }
                };
                if listener.listen(ENDED_CHANNEL).await.is_err() {
                    continue;
                }
                let _ = ended.send(Uuid::nil());
                while let Ok(note) = listener.try_recv().await {
                    match note {
                        Some(note) => {
                            if let Ok(device) = note.payload().parse() {
                                let _ = ended.send(device);
                            }
                        }
                        // Reconnected: notifications may have been missed.
                        None => {
                            let _ = ended.send(Uuid::nil());
                        }
                    }
                }
            }
        });
    }

    // Register once at startup, after the isolated database check. A restart
    // must never reset the original expiry, binding, or consumption marker.
    pub async fn register(&self, db: &Db) -> sqlx::Result<()> {
        let Some(grants) = &self.grants else {
            return Ok(());
        };
        let mut keys = grants.keys().collect::<Vec<_>>();
        keys.sort_unstable();
        let mut tx = db.begin().await?;
        for key in keys {
            sql!(
                "INSERT INTO preview_grants(code_hash,binding_hash,expires_at)
                VALUES ($1,$2,statement_timestamp()+interval '5 minutes') ON CONFLICT DO NOTHING"
            )
            .bind(key.as_slice())
            .bind(grants[key].fingerprint().as_slice())
            .execute(&mut tx)
            .await?;
        }
        tx.commit().await
    }
    /// The caller's session. Its last refresh token is spent from here on:
    /// the client has what it was given for it.
    pub async fn lease(&self, db: &Db, headers: &HeaderMap) -> Result<Lease> {
        self.session(db, headers, true).await
    }
    /// The caller's session, for an answer of who it is: an app older than
    /// 1.19 asks that before it saves the tokens a refresh gave it.
    pub async fn peek(&self, db: &Db, headers: &HeaderMap) -> Result<Lease> {
        self.session(db, headers, false).await
    }
    async fn session(&self, db: &Db, headers: &HeaderMap, spend: bool) -> Result<Lease> {
        let key = bearer(headers)?;
        if self.persistent() {
            let (device, renewed): (Uuid, bool) = sql!(
                "SELECT device_id, prior_refresh_hash IS NOT NULL FROM login_sessions
                WHERE access_hash=$1 AND access_until>clock_timestamp()"
            )
            .bind(key.as_slice())
            .fetch_optional(db)
            .await
            .map_err(unavailable)?
            .ok_or(S::UNAUTHORIZED)?;
            if renewed && spend {
                sql!("UPDATE login_sessions SET prior_refresh_hash=NULL WHERE access_hash=$1")
                    .bind(key.as_slice())
                    .execute(db)
                    .await
                    .map_err(unavailable)?;
            }
            return Ok(Lease {
                device,
                proof: Proof::Session(key, self.ended.subscribe()),
            });
        }
        let sessions = self.sessions.lock().map_err(|_| S::SERVICE_UNAVAILABLE)?;
        let entry = sessions.get(&key).ok_or(S::UNAUTHORIZED)?;
        Ok(Lease {
            device: entry.device,
            proof: Proof::Fixed(entry.closed.subscribe()),
        })
    }
}

type Issued = ([(axum::http::HeaderName, &'static str); 1], Json<Value>);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SignIn {
    /// The installation this client signed in as before. Reused only when it
    /// belongs to the same account and is not revoked: a vault's heads stay
    /// bound to it across sign-out and sign-in.
    #[serde(default)]
    device: Option<Uuid>,
}

pub(super) async fn exchange(
    State(app): State<App>,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Issued> {
    if uri.query().is_some() {
        return Err(S::BAD_REQUEST);
    }
    if let Some(codes) = &app.auth.codes {
        let input: SignIn = serde_json::from_slice(&body).map_err(|_| S::BAD_REQUEST)?;
        let code = normalize_code(bearer_token(&headers)?).ok_or(S::UNAUTHORIZED)?;
        let account = spend(&app.db, &code).await?;
        let mut tx = app.db.begin().await.map_err(unavailable)?;
        let account = match account {
            Some(id) => enabled(&mut tx, id).await?,
            None => {
                let id: Uuid = sql!(
                    "INSERT INTO accounts(issuer,subject)
                    VALUES ('atomd', gen_random_uuid()::text) RETURNING id"
                )
                .scalar(&mut tx)
                .await
                .map_err(unavailable)?;
                sql!("INSERT INTO storage_accounts(account_id,quota_bytes) VALUES ($1,$2)")
                    .bind(id)
                    .bind(codes.quota)
                    .execute(&mut tx)
                    .await
                    .map_err(unavailable)?;
                id
            }
        };
        let device = device_of(&mut tx, account, input.device).await?;
        let result = open_session(&mut tx, device).await?;
        tx.commit().await.map_err(unavailable)?;
        return Ok(result);
    }
    if let Some(dino) = &app.auth.oidc {
        let input: SignIn = serde_json::from_slice(&body).map_err(|_| S::BAD_REQUEST)?;
        // A code a device signed in here made for another one: that one
        // needs no Dino ID. A token of Dino ID's never reads as a code.
        if let Some(code) = bearer_token(&headers).ok().and_then(normalize_code) {
            let account = spend(&app.db, &code).await?.ok_or(S::UNAUTHORIZED)?;
            let mut tx = app.db.begin().await.map_err(unavailable)?;
            let account = enabled(&mut tx, account).await?;
            let device = device_of(&mut tx, account, input.device).await?;
            let result = open_session(&mut tx, device).await?;
            tx.commit().await.map_err(unavailable)?;
            return Ok(result);
        }
        let verified = dino.issuer.verify(&headers).await?;
        let (mut tx, device) = signed_in(&app.db, dino, &verified, input.device).await?;
        let result = open_session(&mut tx, device).await?;
        tx.commit().await.map_err(unavailable)?;
        return Ok(result);
    }
    let grants = app.auth.grants.as_ref().ok_or(S::NOT_FOUND)?;
    let key = bearer(&headers)?;
    let binding = grants.get(&key).ok_or(S::UNAUTHORIZED)?;
    // Commit consumption independently: even a rejected binding burns the code.
    let consumed=sql!("UPDATE preview_grants SET consumed_at=clock_timestamp()
        WHERE code_hash=$1 AND binding_hash=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp()")
        .bind(key.as_slice()).bind(binding.fingerprint().as_slice()).execute(&app.db).await.map_err(unavailable)?;
    if consumed != 1 {
        return Err(S::UNAUTHORIZED);
    }
    // Keep the shared lock through session insertion so a concurrent revoke
    // cannot finish evicting sessions before this one becomes visible.
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    let device: Uuid = sql!("SELECT d.id FROM devices d JOIN accounts a ON a.id=d.account_id
        WHERE a.issuer=$1 AND a.subject=$2 AND d.id=$3 AND d.revoked_at IS NULL AND a.disabled_at IS NULL FOR SHARE OF a,d")
        .bind(&binding.issuer).bind(&binding.subject).bind(binding.device)
        .scalar_optional(&mut tx).await.map_err(unavailable)?.ok_or(S::UNAUTHORIZED)?;
    let result = open_session(&mut tx, device).await?;
    tx.commit().await.map_err(unavailable)?;
    Ok(result)
}

/// Spends the login code `code`: the account it signs in to (None: it makes
/// one). In its own commit: a code never signs in twice, whatever follows.
async fn spend(db: &Db, code: &str) -> Result<Option<Uuid>> {
    let spent: Option<Option<Uuid>> = sql!(
        "UPDATE login_codes SET used_at=clock_timestamp()
        WHERE code_hash=$1 AND used_at IS NULL AND expires_at>clock_timestamp()
        RETURNING account_id"
    )
    .bind(digest(code).as_slice())
    .scalar_optional(db)
    .await
    .map_err(unavailable)?;
    spent.ok_or(S::UNAUTHORIZED)
}

/// The account `id`, held to the end of `tx`, unless it is disabled.
async fn enabled(tx: &mut Tx, id: Uuid) -> Result<Uuid> {
    sql!("SELECT id FROM accounts WHERE id=$1 AND disabled_at IS NULL FOR SHARE")
        .bind(id)
        .scalar_optional(tx)
        .await
        .map_err(unavailable)?
        .ok_or(S::FORBIDDEN)
}

/// `who` signed in with Dino ID: its device, in the transaction the
/// session is to be opened in. With billing, Dino ID is first asked about
/// the account (outside the transaction: it waits for the answer five
/// seconds at most).
pub(super) async fn signed_in(
    db: &Db,
    dino: &Dino,
    who: &Verified,
    previous: Option<Uuid>,
) -> Result<(Tx, Uuid)> {
    if let Quota::Billing(billing) = &dino.quota {
        billing.before_sign_in(db, &who.subject).await;
    }
    let mut tx = db.begin().await.map_err(unavailable)?;
    let device = provision(&mut tx, dino, who, previous).await?;
    Ok((tx, device))
}

// Account by (issuer, subject); a disabled account cannot sign in. The device
// lock is held until the session is inserted, as in the grant path. With
// billing, a new account gets the entitlements kept for it; the lock on them,
// taken first, keeps a change arriving meanwhile from missing the account.
async fn provision(
    tx: &mut Tx,
    dino: &Dino,
    who: &Verified,
    previous: Option<Uuid>,
) -> Result<Uuid> {
    let issuer = dino.issuer.issuer();
    let subject = who.subject.as_str();
    if let Quota::Billing(billing) = &dino.quota {
        crate::billing::lock(tx, issuer, subject)
            .await
            .map_err(unavailable)?;
        // The account it was made for was deleted: it may still be valid
        // for minutes, and never makes a new one.
        if billing
            .outlived(tx, subject, who.issued)
            .await
            .map_err(unavailable)?
        {
            return Err(S::FORBIDDEN);
        }
    }
    let made: Option<Uuid> = sql!(
        "INSERT INTO accounts(issuer,subject) VALUES ($1,$2)
        ON CONFLICT (issuer,subject) DO NOTHING RETURNING id"
    )
    .bind(issuer)
    .bind(subject)
    .scalar_optional(&mut *tx)
    .await
    .map_err(unavailable)?;
    let account: Uuid = sql!(
        "SELECT id FROM accounts WHERE issuer=$1 AND subject=$2 AND disabled_at IS NULL FOR SHARE"
    )
    .bind(issuer)
    .bind(subject)
    .scalar_optional(&mut *tx)
    .await
    .map_err(unavailable)?
    .ok_or(S::FORBIDDEN)?;
    match &dino.quota {
        Quota::Fixed(Some(quota)) => {
            sql!("INSERT INTO storage_accounts(account_id,quota_bytes) VALUES ($1,$2) ON CONFLICT DO NOTHING")
                .bind(account).bind(*quota).execute(&mut *tx).await.map_err(unavailable)?;
        }
        Quota::Fixed(None) => {}
        Quota::Billing(billing) => {
            if made.is_some() {
                billing
                    .first_sign_in(tx, subject, account)
                    .await
                    .map_err(unavailable)?;
            }
        }
    }
    device_of(tx, account, previous).await
}

/// The installation `previous` when it is still this account's, else a new one.
async fn device_of(tx: &mut Tx, account: Uuid, previous: Option<Uuid>) -> Result<Uuid> {
    if let Some(id) = previous {
        let kept: Option<Uuid> = sql!(
            "SELECT id FROM devices WHERE id=$1 AND account_id=$2 AND revoked_at IS NULL FOR SHARE"
        )
        .bind(id)
        .bind(account)
        .scalar_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        if let Some(id) = kept {
            return Ok(id);
        }
    }
    sql!("INSERT INTO devices(account_id) VALUES ($1) RETURNING id")
        .bind(account)
        .scalar(tx)
        .await
        .map_err(unavailable)
}

async fn open_session(tx: &mut Tx, device: Uuid) -> Result<Issued> {
    let access = random_token()?;
    let refresh = random_token()?;
    sql!("INSERT INTO login_sessions(access_hash,refresh_hash,device_id,access_until,refresh_until)
        VALUES ($1,$2,$3,statement_timestamp()+interval '1 hour',statement_timestamp()+interval '720 hours')")
        .bind(digest(&access).as_slice()).bind(digest(&refresh).as_slice()).bind(device)
        .execute(&mut *tx).await.map_err(unavailable)?;
    Ok(issued(access, refresh, 30 * 86400))
}

pub(super) fn random_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| S::SERVICE_UNAVAILABLE)?;
    Ok(hex::encode(bytes))
}

fn issued(access: String, refresh: String, remaining: i64) -> Issued {
    let ttl = remaining.min(3600);
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(json!({"accessToken":access, "expiresIn":ttl,
        "refreshToken":refresh, "refreshExpiresIn":remaining})),
    )
}

/// Renews a login. The token given stays good until the client first uses
/// the ones it gets for it (`lease`): asked again with it, as when the answer
/// was lost, the login is renewed again and those never used are void.
pub(super) async fn refresh(
    State(app): State<App>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Issued> {
    if uri.query().is_some() {
        return Err(S::BAD_REQUEST);
    }
    if !app.auth.persistent() {
        return Err(S::NOT_FOUND);
    }
    let key = bearer(&headers)?;
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    // Acquire locks in device -> session order, matching device revocation.
    let device = sql!(
        "SELECT device_id FROM login_sessions WHERE (refresh_hash=$1 OR prior_refresh_hash=$1)
        AND refresh_until>clock_timestamp()"
    )
    .bind(key.as_slice())
    .scalar_optional(&mut tx)
    .await
    .map_err(unavailable)?
    .ok_or(S::UNAUTHORIZED)?;
    crate::vaults::account(&mut tx, device).await?;
    let access = random_token()?;
    let refresh = random_token()?;
    // PostgreSQL rechecks the old digest after waiting for a competing writer.
    let remaining: i64 = sql!(
        "UPDATE login_sessions SET access_hash=$1, refresh_hash=$2, prior_refresh_hash=$4,
        access_until=least(refresh_until,statement_timestamp()+interval '1 hour')
        WHERE device_id=$3 AND (refresh_hash=$4 OR prior_refresh_hash=$4) AND refresh_until>clock_timestamp()
        RETURNING floor(extract(epoch FROM refresh_until-clock_timestamp()))::bigint"
    )
    .bind(digest(&access).as_slice())
    .bind(digest(&refresh).as_slice())
    .bind(device)
    .bind(key.as_slice())
    .scalar_optional(&mut tx)
    .await
    .map_err(unavailable)?
    .filter(|n: &i64| *n > 0)
    .ok_or(S::UNAUTHORIZED)?;
    notify_ended(&mut tx, device).await.map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    // The old access token's event stream ends; the new one's goes on.
    app.auth.ended(device);
    Ok(issued(access, refresh, remaining))
}

pub(super) async fn logout(State(app): State<App>, uri: Uri, headers: HeaderMap) -> Result<S> {
    if uri.query().is_some() {
        return Err(S::BAD_REQUEST);
    }
    let key = bearer(&headers)?;
    if app.auth.persistent() {
        let mut tx = app.db.begin().await.map_err(unavailable)?;
        let deleted: Option<Uuid> = sql!(
            "DELETE FROM login_sessions WHERE access_hash=$1 AND access_until>clock_timestamp()
            RETURNING device_id"
        )
        .bind(key.as_slice())
        .scalar_optional(&mut tx)
        .await
        .map_err(unavailable)?;
        let device = deleted.ok_or(S::UNAUTHORIZED)?;
        crate::push::drop_device(&mut tx, device).await?;
        notify_ended(&mut tx, device).await.map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        app.auth.ended(device);
        return Ok(S::NO_CONTENT);
    }
    let mut sessions = app
        .auth
        .sessions
        .lock()
        .map_err(|_| S::SERVICE_UNAVAILABLE)?;
    sessions.remove(&key).ok_or(S::UNAUTHORIZED)?;
    Ok(S::NO_CONTENT)
}

/// The PostgreSQL channel instances tell each other ended sessions on.
const ENDED_CHANNEL: &str = "atomd_session_ended";

/// Tells every instance, once `tx` commits, that a session of `device`
/// ended or changed (`Auth::listen`). SQLite's one process knows already.
/// Nil: any may have.
pub(super) async fn notify_ended(tx: &mut Tx, device: Uuid) -> sqlx::Result<()> {
    let Some(conn) = tx.pg() else {
        return Ok(());
    };
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(ENDED_CHANNEL)
        .bind(device.to_string())
        .execute(conn)
        .await
        .map(drop)
}

// One-time sign-in codes: 80 random bits as 16 Crockford base32 characters,
// shown in groups of four. Only their digest is kept.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A code as typed: case, dashes and spaces aside, I/L read as 1 and O as 0.
fn normalize_code(typed: &str) -> Option<String> {
    let code: String = typed
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| match c.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        })
        .collect();
    (code.len() == 16 && code.bytes().all(|b| CROCKFORD.contains(&b))).then_some(code)
}

/// Makes a code that signs in to `account` (None: makes a new account),
/// valid for `minutes`: the code as shown.
pub(super) async fn new_code(
    db: &Db,
    account: Option<Uuid>,
    vault: Option<Uuid>,
    minutes: i64,
) -> std::result::Result<String, sqlx::Error> {
    let mut bytes = [0u8; 10];
    getrandom::fill(&mut bytes).map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    let mut bits = 0u128;
    for b in bytes {
        bits = bits << 8 | u128::from(b);
    }
    let code: String = (0..16)
        .rev()
        .map(|i| CROCKFORD[(bits >> (i * 5) & 31) as usize] as char)
        .collect();
    // Spent and expired codes go after a day: nothing reads them.
    sql!("DELETE FROM login_codes WHERE expires_at < clock_timestamp() - interval '1 day'")
        .execute(db)
        .await?;
    sql!(
        "INSERT INTO login_codes(code_hash,account_id,vault_id,expires_at)
        VALUES ($1,$2,$3,clock_timestamp() + make_interval(mins => $4))"
    )
    .bind(digest(&code).as_slice())
    .bind(account)
    .bind(vault)
    .bind(minutes as i32)
    .execute(db)
    .await?;
    Ok(code
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-"))
}

/// A device signed in makes a code for another device of its account; it
/// lives ten minutes. Where devices sign in by code, or with Dino ID.
pub(super) async fn login_code(
    State(app): State<App>,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Issued> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct For {
        /// The vault the new device is to be added to.
        #[serde(default)]
        vault: Option<Uuid>,
    }
    if uri.query().is_some() {
        return Err(S::BAD_REQUEST);
    }
    if app.auth.codes.is_none() && app.auth.oidc.is_none() {
        return Err(S::NOT_FOUND);
    }
    let input: For = if body.is_empty() {
        For { vault: None }
    } else {
        serde_json::from_slice(&body).map_err(|_| S::BAD_REQUEST)?
    };
    let device = app.device(&headers).await?;
    let mut conn = app.db.acquire().await.map_err(unavailable)?;
    let account = crate::vaults::account(&mut conn, device).await?;
    if let Some(vault) = input.vault {
        let member: bool =
            sql!("SELECT EXISTS (SELECT 1 FROM vault_members WHERE vault_id=$1 AND account_id=$2)")
                .bind(vault)
                .bind(account)
                .scalar(&mut conn)
                .await
                .map_err(unavailable)?;
        if !member {
            return Err(S::NOT_FOUND);
        }
    }
    drop(conn);
    let live: i64 = sql!(
        "SELECT count(*) FROM login_codes
        WHERE account_id=$1 AND used_at IS NULL AND expires_at>clock_timestamp()"
    )
    .bind(account)
    .scalar(&app.db)
    .await
    .map_err(unavailable)?;
    if live >= 5 {
        return Err(S::TOO_MANY_REQUESTS);
    }
    let code = new_code(&app.db, Some(account), input.vault, 10)
        .await
        .map_err(unavailable)?;
    // Its id is its hash: never the code itself in a path a proxy logs.
    let id = hex::encode(digest(&code.replace('-', "")));
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(json!({"id": id, "code": code, "expiresIn": 600})),
    ))
}

/// A code's hash from its id, as [`login_code`] gave it.
fn code_id(id: &str) -> Result<Vec<u8>> {
    match hex::decode(id) {
        Ok(hash) if hash.len() == 32 && id.bytes().all(|b| !b.is_ascii_uppercase()) => Ok(hash),
        _ => Err(S::NOT_FOUND),
    }
}

/// Whether a code this account made is still waiting, was used, or ran
/// out, and the vault it was made for: the device that signed in with it
/// waits to be added there.
pub(super) async fn code_state(
    State(app): State<App>,
    axum::extract::Path(id): axum::extract::Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    if uri.query().is_some() {
        return Err(S::BAD_REQUEST);
    }
    let hash = code_id(&id)?;
    let device = app.device(&headers).await?;
    let mut conn = app.db.acquire().await.map_err(unavailable)?;
    let account = crate::vaults::account(&mut conn, device).await?;
    drop(conn);
    let (used, left, vault): (bool, i64, Option<Uuid>) = sql!(
        "SELECT used_at IS NOT NULL, floor(extract(epoch FROM expires_at-clock_timestamp()))::bigint, vault_id
        FROM login_codes WHERE code_hash=$1 AND account_id=$2"
    )
    .bind(hash)
    .bind(account)
    .fetch_optional(&app.db)
    .await
    .map_err(unavailable)?
    .ok_or(S::NOT_FOUND)?;
    let state = if used {
        "used"
    } else if left > 0 {
        "live"
    } else {
        "expired"
    };
    Ok(Json(
        json!({"state": state, "expiresIn": left.max(0), "vault": vault}),
    ))
}

/// Takes back a code this account made, unless it was used already.
pub(super) async fn drop_code(
    State(app): State<App>,
    axum::extract::Path(id): axum::extract::Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<S> {
    if uri.query().is_some() {
        return Err(S::BAD_REQUEST);
    }
    let hash = code_id(&id)?;
    let device = app.device(&headers).await?;
    let mut conn = app.db.acquire().await.map_err(unavailable)?;
    let account = crate::vaults::account(&mut conn, device).await?;
    drop(conn);
    sql!("DELETE FROM login_codes WHERE code_hash=$1 AND account_id=$2 AND used_at IS NULL")
        .bind(hash)
        .bind(account)
        .execute(&app.db)
        .await
        .map_err(unavailable)?;
    Ok(S::NO_CONTENT)
}

/// First start of a server of one's own: nobody can sign in yet, so a code
/// that makes the first account is printed (each start, until one is used).
pub(super) async fn first_code(db: &Db) -> std::result::Result<Option<String>, sqlx::Error> {
    let anyone: bool = sql!("SELECT EXISTS (SELECT FROM accounts)")
        .scalar(db)
        .await?;
    if anyone {
        return Ok(None);
    }
    new_code(db, None, None, 7 * 24 * 60).await.map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_ambiguous_credentials() {
        let mut headers = HeaderMap::new();
        headers.append("authorization", "Bearer a".parse().unwrap());
        headers.append("authorization", "Bearer b".parse().unwrap());
        assert_eq!(bearer(&headers), Err(S::UNAUTHORIZED));
        let code = "a".repeat(64);
        let one = json!([code, "test", "subject", Uuid::nil()]);
        let duplicate = json!([one, one]).to_string();
        assert!(Auth::configured(None, Some(duplicate), None).is_err());
        assert!(Auth::configured(Some("[]".into()), Some("[]".into()), None).is_err());
    }

    #[test]
    fn codes_are_read_as_typed() {
        let code = "7K2M-9QXD-4RTA-8V1B";
        assert_eq!(normalize_code(code).as_deref(), Some("7K2M9QXD4RTA8V1B"));
        assert_eq!(
            normalize_code("7k2m 9qxd 4rta 8v1b").as_deref(),
            Some("7K2M9QXD4RTA8V1B")
        );
        assert_eq!(
            normalize_code("7K2M-9QXD-4RTA-8VIB").as_deref(),
            Some("7K2M9QXD4RTA8V1B")
        );
        assert_eq!(normalize_code("7K2M-9QXD-4RTA"), None);
        assert_eq!(
            normalize_code("7K2M-9QXD-4RTA-8VUB"),
            None,
            "U is not Crockford"
        );
    }

    #[test]
    fn binding_includes_issuer_subject_and_device() {
        let mut binding = Binding {
            issuer: "a".into(),
            subject: "bc".into(),
            device: Uuid::nil(),
        };
        let original = binding.fingerprint();
        binding.issuer = "ab".into();
        binding.subject = "c".into();
        assert_ne!(binding.fingerprint(), original);
        let previous = binding.fingerprint();
        binding.device = Uuid::max();
        assert_ne!(binding.fingerprint(), previous);
    }
}
