//! Waking a device's app that sleeps: when a vault changes, Apple's push
//! service tells the iPhones and iPads of its members, and atomd syncs in
//! the background. An app in the foreground hears it on its event socket
//! already ([`crate::events`]); this reaches one the system suspended.
//!
//! Off unless `ATOMD_APNS_*` name a key of the app's publisher: a push
//! reaches only the app its key was made for, so a server of one's own
//! has none to send (its devices sync when opened, and on a timer).
//!
//! A push carries no content and no names, only which vaults changed (the
//! server's IDs). Apple allows an app a few background wakes an hour, so
//! a device is woken at most once a minute: changes meanwhile wait and go
//! in one.
use crate::db::{Db, sql};
use crate::{App, Result, unavailable};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode as S},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeSet, HashMap},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;
use uuid::Uuid;

/// How long after a change its push goes: the next changes join it.
const GATHER: Duration = Duration::from_secs(2);
/// A device's pushes at least this far apart.
const SPACING: Duration = Duration::from_secs(60);
/// A push not delivered by then (the device off) is dropped: the app
/// syncs when it next runs anyway.
const EXPIRY: Duration = Duration::from_secs(60 * 60);

/// Apple's push service, signed in with the publisher's key.
pub(crate) struct Apns {
    key: EcdsaKeyPair,
    key_id: String,
    team: String,
    /// The app's bundle ID.
    topic: String,
    /// The provider token and when it was made: Apple wants a new one
    /// between 20 and 60 minutes.
    token: Mutex<Option<(String, Instant)>>,
    http: reqwest::Client,
}

impl Apns {
    /// From `ATOMD_APNS_KEY` (the .p8 file's path), `ATOMD_APNS_KEY_ID`,
    /// `ATOMD_APNS_TEAM_ID` and `ATOMD_APNS_TOPIC`; `None` when the key
    /// isn't set.
    pub(crate) fn from_env() -> std::result::Result<Option<Self>, Box<dyn std::error::Error>> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let Some(path) = var("ATOMD_APNS_KEY") else {
            return Ok(None);
        };
        let pem = std::fs::read_to_string(&path).map_err(|e| format!("ATOMD_APNS_KEY: {e}"))?;
        Ok(Some(Self::new(
            &pem,
            var("ATOMD_APNS_KEY_ID").ok_or("set ATOMD_APNS_KEY_ID")?,
            var("ATOMD_APNS_TEAM_ID").ok_or("set ATOMD_APNS_TEAM_ID")?,
            var("ATOMD_APNS_TOPIC").ok_or("set ATOMD_APNS_TOPIC (the app's bundle ID)")?,
        )?))
    }

    pub(crate) fn new(
        pem: &str,
        key_id: String,
        team: String,
        topic: String,
    ) -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let body: String = pem
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|_| "ATOMD_APNS_KEY: not a .p8 key")?;
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &SystemRandom::new())
                .map_err(|_| "ATOMD_APNS_KEY: not a P-256 private key")?;
        let http = crate::http_client()
            .http2_adaptive_window(true)
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            key,
            key_id,
            team,
            topic,
            token: Mutex::new(None),
            http,
        })
    }

    /// The provider token (a JWT, ES256), made again after 40 minutes.
    fn bearer(&self, renew: bool) -> String {
        let mut slot = self.token.lock().unwrap();
        if !renew
            && let Some((token, made)) = slot.as_ref()
            && made.elapsed() < Duration::from_secs(40 * 60)
        {
            return token.clone();
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let header = URL_SAFE_NO_PAD.encode(json!({"alg":"ES256","kid":self.key_id}).to_string());
        let claims = URL_SAFE_NO_PAD.encode(json!({"iss":self.team,"iat":now}).to_string());
        let input = format!("{header}.{claims}");
        let signature = self
            .key
            .sign(&SystemRandom::new(), input.as_bytes())
            .expect("signing with a P-256 key");
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()));
        *slot = Some((token.clone(), Instant::now()));
        token
    }

    async fn send(&self, to: &Recipient, body: &str) -> Outcome {
        let host = if to.sandbox {
            "api.sandbox.push.apple.com"
        } else {
            "api.push.apple.com"
        };
        let url = format!("https://{host}/3/device/{}", hex::encode(&to.token));
        let expires = SystemTime::now()
            .checked_add(EXPIRY)
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        let mut renewed = false;
        loop {
            let response = self
                .http
                .post(&url)
                .version(reqwest::Version::HTTP_2)
                .header("authorization", format!("bearer {}", self.bearer(renewed)))
                .header("apns-topic", &self.topic)
                .header("apns-push-type", "background")
                .header("apns-priority", "5")
                .header("apns-expiration", expires.to_string())
                .header("content-type", "application/json")
                .body(body.to_owned())
                .send()
                .await;
            let Ok(response) = response else {
                return Outcome::Failed;
            };
            let status = response.status().as_u16();
            if status == 200 {
                return Outcome::Sent;
            }
            #[derive(Deserialize)]
            struct Reason {
                reason: String,
            }
            let reason = response
                .json::<Reason>()
                .await
                .map(|r| r.reason)
                .unwrap_or_default();
            return match (status, reason.as_str()) {
                (403, "ExpiredProviderToken") if !renewed => {
                    renewed = true;
                    continue;
                }
                (410, _) | (400, "BadDeviceToken" | "DeviceTokenNotForTopic") => Outcome::Gone,
                _ => {
                    eprintln!("push: Apple answered {status} {reason}");
                    Outcome::Failed
                }
            };
        }
    }
}

/// Where a push goes.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Recipient {
    device: Uuid,
    token: Vec<u8>,
    sandbox: bool,
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Sent,
    /// The app is gone from the device (or the token was never good): its
    /// token is forgotten.
    Gone,
    Failed,
}

/// Who sends the pushes: Apple, or (tests) a list of what would go.
pub(crate) enum Gateway {
    Apns(Box<Apns>),
    #[cfg(test)]
    Record(mpsc::UnboundedSender<(Recipient, serde_json::Value)>),
}

impl Gateway {
    async fn send(&self, to: &Recipient, body: &str) -> Outcome {
        match self {
            Self::Apns(apns) => apns.send(to, body).await,
            #[cfg(test)]
            Self::Record(tx) => {
                let _ = tx.send((to.clone(), serde_json::from_str(body).unwrap()));
                Outcome::Sent
            }
        }
    }
}

/// The pushes, sent from a task of their own: a change only queues one.
#[derive(Clone)]
pub(crate) struct Push(mpsc::UnboundedSender<(Uuid, Uuid)>);

impl Push {
    pub(crate) fn start(db: Db, gateway: Gateway) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(run(db, gateway, rx));
        Self(tx)
    }

    /// The vault `vault` changed, by the installation `writer`: every other
    /// device of its members is told.
    pub(crate) fn changed(&self, vault: Uuid, writer: Uuid) {
        let _ = self.0.send((vault, writer));
    }
}

/// A push waiting to go to a device.
struct Due {
    at: Instant,
    to: Recipient,
    vaults: BTreeSet<Uuid>,
}

async fn run(db: Db, gateway: Gateway, mut rx: mpsc::UnboundedReceiver<(Uuid, Uuid)>) {
    let mut due: HashMap<Uuid, Due> = HashMap::new();
    let mut sent: HashMap<Uuid, Instant> = HashMap::new();
    loop {
        let next = due.values().map(|d| d.at).min();
        let change = match next {
            Some(at) => tokio::select! {
                change = rx.recv() => change,
                _ = tokio::time::sleep_until(at.into()) => {
                    let now = Instant::now();
                    let ready: Vec<Uuid> =
                        due.iter().filter(|(_, d)| d.at <= now).map(|(k, _)| *k).collect();
                    for device in ready {
                        let Some(d) = due.remove(&device) else { continue };
                        let body = json!({
                            "aps": {"content-available": 1},
                            "vaults": d.vaults.iter().map(Uuid::to_string).collect::<Vec<_>>(),
                        })
                        .to_string();
                        sent.insert(device, Instant::now());
                        if gateway.send(&d.to, &body).await == Outcome::Gone {
                            forget(&db, &d.to).await;
                        }
                    }
                    sent.retain(|_, at| at.elapsed() < SPACING);
                    continue;
                },
            },
            None => rx.recv().await,
        };
        let Some((vault, writer)) = change else {
            return;
        };
        let Ok(recipients) = recipients(&db, vault, writer).await else {
            continue;
        };
        let now = Instant::now();
        for to in recipients {
            let earliest = sent.get(&to.device).map_or(now, |at| *at + SPACING);
            let entry = due.entry(to.device).or_insert_with(|| Due {
                at: (now + GATHER).max(earliest),
                to: to.clone(),
                vaults: BTreeSet::new(),
            });
            entry.to = to;
            entry.vaults.insert(vault);
        }
    }
}

/// The devices to wake for a change of `vault`: its members' installations
/// with a push token, but the one that made the change.
async fn recipients(db: &Db, vault: Uuid, writer: Uuid) -> sqlx::Result<Vec<Recipient>> {
    let rows: Vec<(Uuid, Vec<u8>, String)> = sql!(
        "SELECT t.device_id,t.token,t.environment FROM push_tokens t
         JOIN devices d ON d.id=t.device_id
         JOIN accounts a ON a.id=d.account_id
         JOIN vault_members m ON m.account_id=a.id
         JOIN vaults v ON v.id=m.vault_id
         WHERE m.vault_id=$1 AND m.revoked_at IS NULL AND v.deleted_at IS NULL
           AND d.revoked_at IS NULL AND a.disabled_at IS NULL AND d.id<>$2"
    )
    .bind(vault)
    .bind(writer)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(device, token, environment)| Recipient {
            device,
            token,
            sandbox: environment == "sandbox",
        })
        .collect())
}

/// Forgets a token Apple no longer knows, unless the device gave another.
async fn forget(db: &Db, to: &Recipient) {
    let _ = sql!("DELETE FROM push_tokens WHERE device_id=$1 AND token=$2")
        .bind(to.device)
        .bind(to.token.clone())
        .execute(db)
        .await;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    /// "apns": Apple's.
    service: String,
    /// The device token, in hex.
    token: String,
    /// "production" or "sandbox" (a development build).
    environment: String,
}

/// Where this installation's app is woken: given again whenever the system
/// hands the app its token. 404 on a server that sends no pushes.
pub(super) async fn register(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Registration>,
) -> Result<S> {
    if app.push.is_none() {
        return Err(S::NOT_FOUND);
    }
    let token = hex::decode(&input.token).map_err(|_| S::BAD_REQUEST)?;
    if input.service != "apns"
        || !(1..=256).contains(&token.len())
        || !matches!(input.environment.as_str(), "production" | "sandbox")
    {
        return Err(S::BAD_REQUEST);
    }
    let device = app.device(&headers).await?;
    let mut tx = app.db.begin().await.map_err(unavailable)?;
    // A token is one app on one device: another installation that had it
    // (the app reinstalled, signed in again) is no longer there.
    sql!("DELETE FROM push_tokens WHERE service=$1 AND token=$2 AND device_id<>$3")
        .bind(input.service.as_str())
        .bind(token.clone())
        .bind(device)
        .execute(&mut tx)
        .await
        .map_err(unavailable)?;
    sql!(
        "INSERT INTO push_tokens(device_id,service,token,environment) VALUES($1,$2,$3,$4)
         ON CONFLICT (device_id) DO UPDATE SET service=excluded.service,token=excluded.token,
             environment=excluded.environment,updated_at=now()"
    )
    .bind(device)
    .bind(input.service.as_str())
    .bind(token)
    .bind(input.environment.as_str())
    .execute(&mut tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(S::NO_CONTENT)
}

/// This installation is woken no more (the user turned it off).
pub(super) async fn unregister(State(app): State<App>, headers: HeaderMap) -> Result<S> {
    let device = app.device(&headers).await?;
    sql!("DELETE FROM push_tokens WHERE device_id=$1")
        .bind(device)
        .execute(&app.db)
        .await
        .map_err(unavailable)?;
    Ok(S::NO_CONTENT)
}

/// An installation signed out or revoked: its app is woken no more.
pub(super) async fn drop_device(tx: &mut crate::db::Tx, device: Uuid) -> Result<()> {
    sql!("DELETE FROM push_tokens WHERE device_id=$1")
        .bind(device)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A provider token is three parts, the signature 64 bytes, made
    /// with the key from a .p8 file (PKCS#8 in PEM).
    #[test]
    fn provider_token() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n");
        let apns = Apns::new(
            &pem,
            "KEY123".into(),
            "TEAM456".into(),
            "app.example".into(),
        )
        .unwrap();
        let token = apns.bearer(false);
        let parts: Vec<_> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header, json!({"alg":"ES256","kid":"KEY123"}));
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "TEAM456");
        assert_eq!(URL_SAFE_NO_PAD.decode(parts[2]).unwrap().len(), 64);
        assert_eq!(apns.bearer(false), token, "kept");
        assert!(Apns::new("nope", "k".into(), "t".into(), "a".into()).is_err());
    }

    /// Apple, reached over HTTP/2, refuses a key it doesn't know: the
    /// request itself was well made. Needs the network.
    #[tokio::test]
    #[ignore]
    async fn apple_answers() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----");
        let apns = Apns::new(
            &pem,
            "ABCDEFGHIJ".into(),
            "ABCDEFGHIJ".into(),
            "app.example".into(),
        )
        .unwrap();
        let to = Recipient {
            device: Uuid::nil(),
            token: vec![0xab; 32],
            sandbox: true,
        };
        assert_eq!(
            apns.send(&to, r#"{"aps":{"content-available":1}}"#).await,
            Outcome::Failed
        );
    }
}
