//! Storage from Dino ID entitlements: atomd Sync's billing. A server of
//! one's own leaves it off (no `ATOMD_DINO_PRODUCT` and the rest), and
//! its accounts keep the storage they were made with.
//!
//! With billing on, storage comes only from Dino ID. At every sign-in
//! this server asks Dino ID for the account's entitlements; Dino ID
//! counts the first question as the account's first use, grants what a
//! first use earns (the free storage) and answers with a full snapshot,
//! kept as below (at seq 0 when the account had no change yet). The
//! sign-in waits for the answer five seconds at most; with no answer it
//! goes by what is kept, an account of which nothing is kept has no
//! storage and is read-only, and every minute the server asks again
//! about those (waiting longer after each failure).
//!
//! Dino ID then tells this server of every change of an account's
//! entitlements in the product, as a full snapshot of them: pushed to
//! `POST /v1/billing/hook`, signed with a secret both share, and listed
//! by a changes feed this server reads at start and every ten minutes,
//! should a push have been lost. A snapshot is applied only over an
//! older one of the same account (Dino ID's `seq`), so a repeat or a
//! late arrival changes nothing. One that comes before the account's
//! first sign-in is kept and applied when the account is made.
//!
//! A person may delete their account in this product; the Dino ID stays
//! and may come back. Everything Dino ID says about the account from then
//! on names the time (`productAccountDeletedAt`). The first word of a
//! later time than the one kept removes everything of the account
//! ([`crate::deletion`]), whichever change brings it; then the change
//! counts as any other. Tokens Dino ID issued until that time are
//! refused: both times are Dino ID's, so no clocks are compared. The
//! question at a sign-in is what makes sure that a person who came back
//! before the word did starts with a new account.
//!
//! The sync entitlement present: the account's quota is the
//! `params.storageBytes` of the entitlement's period that covers now
//! (50 GB until a day, 200 MB after it), and the account may write until
//! the entitlement's `until` and the grace days after (no `until`: for
//! good). When a period ends, the snapshot kept is applied again: the
//! account's `quota_changes_at` says when, and a task looks every minute
//! for accounts whose time came, so the quota follows within a minute
//! with no new snapshot. A snapshot without periods: its `params`, for
//! good. No sync entitlement: read-only from then on; the files and the
//! quota are kept, and reading goes on.
use crate::db::{Db, Tx, sql};
use crate::{App, unavailable};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode as S, Uri},
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// A hook's body: one change, a few entitlements.
pub(crate) const HOOK_BODY: usize = 64 << 10;
/// How far a hook's signing time may be from this server's clock.
const TOLERANCE: u64 = 300;
/// Hooks applied at once; more wait their turn.
const HOOKS_AT_ONCE: usize = 4;
/// Changes asked of the feed at once, and the most its answer may weigh.
const PAGE: u32 = 200;
const PAGE_BYTES: usize = 8 << 20;
/// How often the feed is read (give or take a minute).
const EVERY: Duration = Duration::from_secs(600);
/// How long a sign-in waits for Dino ID's answer about a new account.
const ASK_TIMEOUT: Duration = Duration::from_secs(5);
/// How often quotas due to change, and accounts not asked about yet, are looked for.
const TICK: Duration = Duration::from_secs(60);
/// Accounts asked about, and quotas changed, in one tick at most.
const AT_ONCE: i64 = 100;
/// PostgreSQL advisory locks on one account's entitlements: this class
/// ("bill"), and a key from the account's issuer and subject.
const LOCK_CLASS: i32 = 0x6269_6c6c;

/// All set: billing on. None set: off.
pub(crate) const REQUIRED: [&str; 4] = [
    "ATOMD_DINO_PRODUCT",
    "ATOMD_DINO_BILLING_HOOK_SECRET",
    "ATOMD_DINO_BILLING_CLIENT",
    "ATOMD_DINO_BILLING_CLIENT_SECRET",
];
const OPTIONAL: [&str; 2] = ["ATOMD_DINO_SYNC_ENTITLEMENT", "ATOMD_BILLING_GRACE_DAYS"];

/// Billing's settings. Never printed: two of them are secrets.
pub(crate) struct Billing {
    /// `ATOMD_DINO_ISSUER`: the only `iss` a change may name.
    issuer: String,
    product: String,
    entitlement: String,
    grace_ms: i64,
    hook_secret: String,
    api: Api,
    hooks: tokio::sync::Semaphore,
    /// When a refused signature was last told, in seconds since 1970: once a minute at most.
    refusal_told: AtomicU64,
}

/// Dino ID's changes feed and its answers about one account: where, and
/// as which Dino ID client.
struct Api {
    feed: reqwest::Url,
    /// Ends with the subject asked about.
    entitlements: reqwest::Url,
    client: String,
    secret: String,
    http: reqwest::Client,
}

/// `ATOMD_DINO_PRODUCT` and the rest from the environment: None when
/// none is set. `issuer` is `ATOMD_DINO_ISSUER` (None: devices do not
/// sign in with Dino ID, and billing cannot be on).
pub(crate) fn from_env(issuer: Option<&str>) -> Result<Option<Billing>, String> {
    from_vars(|name| std::env::var(name).ok(), issuer)
}

/// [`from_env`] from any source of variables.
pub(crate) fn from_vars(
    var: impl Fn(&str) -> Option<String>,
    issuer: Option<&str>,
) -> Result<Option<Billing>, String> {
    let var = |name: &str| {
        var(name)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let set: Vec<&str> = REQUIRED
        .iter()
        .chain(&OPTIONAL)
        .copied()
        .filter(|name| var(name).is_some())
        .collect();
    if set.is_empty() {
        return Ok(None);
    }
    let Some(issuer) = issuer else {
        return Err(format!(
            "{} set: billing is only for ATOMD_SIGN_IN=dino",
            set.join(", ")
        ));
    };
    let missing: Vec<&str> = REQUIRED
        .iter()
        .copied()
        .filter(|name| var(name).is_none())
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "billing needs all of {} (or none, to leave it off); not set: {}",
            REQUIRED.join(", "),
            missing.join(", ")
        ));
    }
    let product = var("ATOMD_DINO_PRODUCT").unwrap_or_default();
    if !is_id(&product, 2) {
        return Err("ATOMD_DINO_PRODUCT: the product's ID in Dino ID (a-z, 0-9 and -)".into());
    }
    let entitlement = var("ATOMD_DINO_SYNC_ENTITLEMENT").unwrap_or_else(|| "sync".into());
    if !is_id(&entitlement, 1) {
        return Err("ATOMD_DINO_SYNC_ENTITLEMENT: an entitlement key (a-z, 0-9 and -)".into());
    }
    let grace_days = match var("ATOMD_BILLING_GRACE_DAYS") {
        None => 7,
        Some(days) => days
            .parse::<i64>()
            .ok()
            .filter(|d| (0..=365).contains(d))
            .ok_or("ATOMD_BILLING_GRACE_DAYS: 0 to 365")?,
    };
    let hook_secret = var("ATOMD_DINO_BILLING_HOOK_SECRET").unwrap_or_default();
    if hook_secret.len() < 32 {
        return Err(
            "ATOMD_DINO_BILLING_HOOK_SECRET: the secret Dino ID gave when the hook was set".into(),
        );
    }
    // Dino ID's API is on the issuer's origin; over https, but on this machine.
    let url = reqwest::Url::parse(issuer).map_err(|_| "ATOMD_DINO_ISSUER is not a URL")?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if !(url.scheme() == "https" || url.scheme() == "http" && loopback) {
        return Err("ATOMD_DINO_ISSUER: https for billing (http only on this machine)".into());
    }
    let http = crate::http_client()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| "billing: no HTTP client")?;
    let api = |path: &str| {
        reqwest::Url::parse(&format!(
            "{}/api/products/{product}/{path}",
            url.origin().ascii_serialization()
        ))
        .map_err(|_| "ATOMD_DINO_ISSUER is not a URL")
    };
    Ok(Some(Billing {
        api: Api {
            feed: api("entitlement-changes")?,
            entitlements: api("entitlements")?,
            client: var("ATOMD_DINO_BILLING_CLIENT").unwrap_or_default(),
            secret: var("ATOMD_DINO_BILLING_CLIENT_SECRET").unwrap_or_default(),
            http,
        },
        issuer: issuer.to_owned(),
        product,
        entitlement,
        grace_ms: grace_days * 86_400_000,
        hook_secret,
        hooks: tokio::sync::Semaphore::new(HOOKS_AT_ONCE),
        refusal_told: AtomicU64::new(0),
    }))
}

/// Dino ID's IDs: a-z, 0-9 and -, not starting with -, at most 32.
fn is_id(s: &str, min: usize) -> bool {
    (min..=32).contains(&s.len())
        && s.bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_lowercase() || b.is_ascii_digit() || (b == b'-' && i > 0))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Now, in milliseconds since 1970.
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// An ISO 8601 time in milliseconds since 1970.
fn ms(time: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(time)
        .ok()
        .map(|t| t.timestamp_millis())
}

/// One change, as pushed, as the feed lists it and as Dino ID answers
/// about an account. Fields Dino ID may add later are passed over.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Change {
    seq: i64,
    iss: String,
    sub: String,
    product: String,
    entitlements: Vec<Entitlement>,
    /// ISO 8601: when the account was last deleted in this product.
    #[serde(default)]
    product_account_deleted_at: Option<String>,
}

impl Change {
    /// When the account was last deleted, in milliseconds since 1970.
    fn deleted_ms(&self) -> Result<Option<i64>, &'static str> {
        let Some(time) = &self.product_account_deleted_at else {
            return Ok(None);
        };
        ms(time)
            .map(Some)
            .ok_or("its productAccountDeletedAt is not an ISO 8601 time")
    }
}

#[derive(Deserialize, Serialize)]
struct Entitlement {
    key: String,
    /// ISO 8601; None: for good.
    until: Option<String>,
    /// Those in force at the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    params: Option<Value>,
    /// From the one under way, in order and back to back, to `until`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    periods: Option<Vec<Period>>,
}

#[derive(Deserialize, Serialize)]
struct Period {
    /// ISO 8601.
    from: String,
    /// ISO 8601; None: for good. The next period's `from`.
    #[serde(default)]
    until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    params: Option<Value>,
}

/// What a snapshot means for the account's storage now.
enum Terms {
    /// No sync entitlement: read-only.
    Lapsed,
    Sync {
        /// None: no valid `storageBytes`; the quota is kept.
        quota: Option<i64>,
        /// Writable until (grace included), in milliseconds since 1970; None: for good.
        until: Option<i64>,
        /// When the next period begins, in milliseconds since 1970; None: none does.
        changes_at: Option<i64>,
    },
}

/// What became of a change.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Outcome {
    Applied,
    /// No account yet: kept for its first sign-in.
    Kept,
    /// Not newer than the one applied: nothing done.
    Stale,
    /// The account was deleted: everything it had went.
    Deleted,
}
impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Applied => "applied",
            Self::Kept => "kept for the account's first sign-in",
            Self::Stale => "not newer than the one applied; nothing done",
            Self::Deleted => "applied: the account was deleted",
        })
    }
}

/// Serializes the changes of one account (PostgreSQL; SQLite's
/// transactions take turns already): a change and the account's first
/// sign-in never miss each other.
pub(crate) async fn lock(tx: &mut Tx, issuer: &str, subject: &str) -> sqlx::Result<()> {
    let Some(conn) = tx.pg() else {
        return Ok(());
    };
    let digest = Sha256::digest(serde_json::json!([issuer, subject]).to_string());
    let key = i32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(LOCK_CLASS)
        .bind(key)
        .execute(conn)
        .await?;
    Ok(())
}

impl Billing {
    pub fn product(&self) -> &str {
        &self.product
    }

    /// Whether `header` (`t=<seconds>, v1=<hex>`) signs `body` with the
    /// hook secret, at a time within five minutes of `now`.
    fn signed(&self, header: Option<&str>, body: &[u8], now: u64) -> bool {
        let Some(header) = header else {
            return false;
        };
        let (mut t, mut signatures) = (None, Vec::new());
        for part in header.split(',') {
            match part.trim().split_once('=') {
                Some(("t", v))
                    if t.is_none()
                        && (1..=12).contains(&v.len())
                        && v.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    t = Some(v)
                }
                Some(("v1", v)) if v.len() == 64 => match hex::decode(v) {
                    Ok(signature) => signatures.push(signature),
                    Err(_) => return false,
                },
                _ => return false,
            }
        }
        let Some(t) = t else {
            return false;
        };
        if !t.parse::<u64>().is_ok_and(|t| t.abs_diff(now) <= TOLERANCE) {
            return false;
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(self.hook_secret.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(t.as_bytes());
        mac.update(b".");
        mac.update(body);
        // Compared in constant time.
        signatures
            .iter()
            .any(|signature| mac.clone().verify_slice(signature).is_ok())
    }

    /// Tells a refused signature, once a minute at most: whoever sends
    /// them cannot fill the log.
    fn tell_refusal(&self) {
        let now = unix_now();
        let last = self.refusal_told.load(Ordering::Relaxed);
        if now >= last + 60
            && self
                .refusal_told
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            eprintln!(
                "billing: a hook without a valid signature was refused (wrong \
                 ATOMD_DINO_BILLING_HOOK_SECRET, a clock off by minutes, or not Dino ID)"
            );
        }
    }

    /// What `change` means here: None when it is another product's
    /// (passed over); an error when it cannot be applied.
    fn check(&self, change: &Change) -> Result<Option<Terms>, &'static str> {
        if change.iss != self.issuer {
            return Err("another issuer than ATOMD_DINO_ISSUER");
        }
        if change.product != self.product {
            return Ok(None);
        }
        if change.seq <= 0 || change.sub.is_empty() || change.sub.len() > 255 {
            return Err("no seq or no subject");
        }
        change.deleted_ms()?;
        self.terms(&change.entitlements, now_ms()).map(Some)
    }

    /// What `entitlements` mean for the account's storage at `now`
    /// (milliseconds since 1970).
    fn terms(&self, entitlements: &[Entitlement], now: i64) -> Result<Terms, &'static str> {
        let Some(sync) = entitlements.iter().find(|e| e.key == self.entitlement) else {
            return Ok(Terms::Lapsed);
        };
        let until = match &sync.until {
            None => None,
            Some(until) => Some(
                ms(until)
                    .ok_or("its until is not an ISO 8601 time")?
                    .checked_add(self.grace_ms)
                    .ok_or("its until is out of range")?,
            ),
        };
        let (params, changes_at) = match sync.periods.as_deref() {
            None | Some([]) => (sync.params.as_ref(), None),
            Some(periods) => {
                let starts = periods
                    .iter()
                    .map(|p| ms(&p.from))
                    .collect::<Option<Vec<i64>>>()
                    .ok_or("a period's from is not an ISO 8601 time")?;
                if starts.windows(2).any(|w| w[0] >= w[1]) {
                    return Err("its periods are out of order");
                }
                // The last one begun: in the grace days after the end, the
                // last; the first should none have begun by this clock.
                let at = starts.iter().rposition(|from| *from <= now).unwrap_or(0);
                (periods[at].params.as_ref(), starts.get(at + 1).copied())
            }
        };
        let quota = params
            .and_then(|p| p.get("storageBytes"))
            .and_then(Value::as_i64)
            .filter(|q| *q >= 0);
        Ok(Terms::Sync {
            quota,
            until,
            changes_at,
        })
    }

    /// Applies `change` in a transaction of its own.
    async fn commit(&self, db: &Db, change: &Change, terms: &Terms) -> sqlx::Result<Outcome> {
        let mut tx = db.begin().await?;
        let outcome = self.apply(&mut tx, change, terms).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    /// Deletes what the account had if `change` names a later deletion
    /// than the one kept; then records it when it is newer than the one
    /// recorded, and applies it when the account exists.
    ///
    /// The deletion goes by its time, not by `seq`: one that never came
    /// (a push lost, a server from before this) is made good by any word
    /// after it.
    async fn apply(&self, tx: &mut Tx, change: &Change, terms: &Terms) -> sqlx::Result<Outcome> {
        lock(tx, &change.iss, &change.sub).await?;
        let told = change.deleted_ms().ok().flatten();
        let deleted = told > self.deleted_ms(tx, &change.sub).await?;
        if deleted {
            crate::deletion::account(tx, &change.iss, &change.sub).await?;
        }
        let recorded = self.record(tx, change, terms).await?;
        if !deleted {
            return Ok(recorded);
        }
        sql!(
            "UPDATE billing_snapshots SET deleted_ms=$4
            WHERE issuer=$1 AND subject=$2 AND product=$3"
        )
        .bind(&change.iss)
        .bind(&change.sub)
        .bind(&change.product)
        .bind(told)
        .execute(&mut *tx)
        .await?;
        Ok(Outcome::Deleted)
    }

    /// When `subject` last deleted the account, as far as known here.
    /// The caller holds [`lock`].
    async fn deleted_ms(&self, tx: &mut Tx, subject: &str) -> sqlx::Result<Option<i64>> {
        let kept: Option<Option<i64>> = sql!(
            "SELECT deleted_ms FROM billing_snapshots
            WHERE issuer=$1 AND subject=$2 AND product=$3"
        )
        .bind(&self.issuer)
        .bind(subject)
        .bind(&self.product)
        .scalar_optional(tx)
        .await?;
        Ok(kept.flatten())
    }

    async fn record(&self, tx: &mut Tx, change: &Change, terms: &Terms) -> sqlx::Result<Outcome> {
        let snapshot = serde_json::to_string(&change.entitlements).expect("entitlements serialize");
        let newer: Option<i64> = sql!(
            "INSERT INTO billing_snapshots(issuer,subject,product,seq,snapshot) VALUES ($1,$2,$3,$4,$5)
            ON CONFLICT (issuer,subject,product) DO UPDATE
            SET seq=excluded.seq, snapshot=excluded.snapshot, received_at=now()
            WHERE billing_snapshots.seq<excluded.seq RETURNING seq"
        )
        .bind(&change.iss)
        .bind(&change.sub)
        .bind(&change.product)
        .bind(change.seq)
        .bind(snapshot)
        .scalar_optional(&mut *tx)
        .await?;
        if newer.is_none() {
            return Ok(Outcome::Stale);
        }
        let account: Option<Uuid> = sql!("SELECT id FROM accounts WHERE issuer=$1 AND subject=$2")
            .bind(&change.iss)
            .bind(&change.sub)
            .scalar_optional(&mut *tx)
            .await?;
        let Some(account) = account else {
            return Ok(Outcome::Kept);
        };
        self.grant(tx, account, terms, change.seq).await?;
        Ok(Outcome::Applied)
    }

    /// The account's storage as `terms` say.
    async fn grant(&self, tx: &mut Tx, account: Uuid, terms: &Terms, seq: i64) -> sqlx::Result<()> {
        match *terms {
            // Read-only from now, or from when it became so.
            Terms::Lapsed => sql!(
                "UPDATE storage_accounts SET quota_changes_at=NULL,
                writable_until=least(coalesce(writable_until,now()),now())
                WHERE account_id=$1"
            )
            .bind(account)
            .execute(tx)
            .await
            .map(drop),
            Terms::Sync {
                quota: Some(quota),
                until,
                changes_at,
            } => sql!(
                pg: "INSERT INTO storage_accounts(account_id,quota_bytes,writable_until,quota_changes_at)
                VALUES ($1,$2,to_timestamp($3::bigint/1000.0),to_timestamp($4::bigint/1000.0))
                ON CONFLICT (account_id) DO UPDATE
                SET quota_bytes=excluded.quota_bytes, writable_until=excluded.writable_until,
                quota_changes_at=excluded.quota_changes_at",
                sqlite: "INSERT INTO storage_accounts(account_id,quota_bytes,writable_until,quota_changes_at)
                VALUES ($1,$2,$3,$4)
                ON CONFLICT (account_id) DO UPDATE
                SET quota_bytes=excluded.quota_bytes, writable_until=excluded.writable_until,
                quota_changes_at=excluded.quota_changes_at",
            )
            .bind(account)
            .bind(quota)
            .bind(until)
            .bind(changes_at)
            .execute(tx)
            .await
            .map(drop),
            // Never a row without a quota: that would be storage without a limit.
            Terms::Sync {
                quota: None,
                until,
                changes_at,
            } => {
                eprintln!(
                    "billing: change {seq}: the {} entitlement has no storageBytes \
                     (a whole number of bytes) now; the quota is kept",
                    self.entitlement
                );
                sql!(
                    pg: "UPDATE storage_accounts SET writable_until=to_timestamp($2::bigint/1000.0),
                    quota_changes_at=to_timestamp($3::bigint/1000.0) WHERE account_id=$1",
                    sqlite: "UPDATE storage_accounts SET writable_until=$2, quota_changes_at=$3
                    WHERE account_id=$1",
                )
                .bind(account)
                .bind(until)
                .bind(changes_at)
                .execute(tx)
                .await
                .map(drop)
            }
        }
    }

    /// Applies the snapshot kept for `account` as it reads now. The
    /// caller holds [`lock`].
    async fn reapply(
        &self,
        tx: &mut Tx,
        account: Uuid,
        seq: i64,
        snapshot: &str,
    ) -> sqlx::Result<()> {
        let terms = serde_json::from_str::<Vec<Entitlement>>(snapshot)
            .map_err(|_| "it cannot be read")
            .and_then(|entitlements| self.terms(&entitlements, now_ms()));
        match terms {
            Ok(terms) => self.grant(tx, account, &terms, seq).await,
            Err(why) => {
                eprintln!("billing: change {seq} kept cannot be applied: {why}");
                sql!("UPDATE storage_accounts SET quota_changes_at=NULL WHERE account_id=$1")
                    .bind(account)
                    .execute(tx)
                    .await
                    .map(drop)
            }
        }
    }

    /// A new account of `subject`, made in `tx`: the snapshot kept for
    /// it (if any) applied. The caller holds [`lock`] since before the
    /// account was made.
    pub(crate) async fn first_sign_in(
        &self,
        tx: &mut Tx,
        subject: &str,
        account: Uuid,
    ) -> sqlx::Result<()> {
        let kept: Option<(i64, String)> = sql!(
            "SELECT seq,snapshot FROM billing_snapshots WHERE issuer=$1 AND subject=$2 AND product=$3"
        )
        .bind(&self.issuer)
        .bind(subject)
        .bind(&self.product)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((seq, snapshot)) = kept {
            self.reapply(tx, account, seq, &snapshot).await?;
        }
        Ok(())
    }

    /// Whether a token Dino ID issued at `issued` (seconds since 1970) is
    /// from before `subject` last deleted the account. A second is not
    /// exact: one issued in the deletion's own is too. The caller holds
    /// [`lock`].
    pub(crate) async fn outlived(
        &self,
        tx: &mut Tx,
        subject: &str,
        issued: Option<u64>,
    ) -> sqlx::Result<bool> {
        let deleted = self.deleted_ms(tx, subject).await?;
        let issued = issued.map_or(0, |s| i64::try_from(s).unwrap_or(0).saturating_mul(1000));
        Ok(deleted.is_some_and(|deleted| issued <= deleted))
    }

    /// Asks Dino ID about the account of `subject`, who is signing in. A
    /// failure is told in the log: the sign-in goes by what is kept, and
    /// with nothing kept the account is read-only until
    /// [`Self::ask_pending`] gets an answer.
    pub(crate) async fn before_sign_in(&self, db: &Db, subject: &str) {
        if let Err(e) = self.ask(db, subject).await {
            eprintln!("billing: asking about an account at its sign-in: {e}");
        }
    }

    /// Asks Dino ID for `subject`'s entitlements (Dino ID counts it as
    /// the account's first use) and applies the answer as a change.
    pub(crate) async fn ask(&self, db: &Db, subject: &str) -> Result<Outcome, DinoError> {
        if subject.is_empty() || subject.len() > 255 {
            return Err(DinoError::Malformed("no subject to ask about"));
        }
        let mut url = self.api.entitlements.clone();
        url.path_segments_mut()
            .map_err(|_| DinoError::Malformed("no address to ask"))?
            .push(subject);
        let (status, body) = self.get(url, ASK_TIMEOUT, HOOK_BODY).await?;
        let change = if status == 200 {
            serde_json::from_slice::<Change>(&body)
                .map_err(|_| DinoError::Malformed("an answer it cannot read"))?
        } else {
            // 404: an account Dino ID does not know has no entitlements;
            // any other 404 (no such address) is not an answer.
            let unknown = serde_json::from_slice::<Value>(&body)
                .is_ok_and(|v| v["error"] == "unknown_subject");
            if !unknown {
                return Err(DinoError::Status(status));
            }
            Change {
                seq: 0,
                iss: self.issuer.clone(),
                sub: subject.to_owned(),
                product: self.product.clone(),
                entitlements: Vec::new(),
                product_account_deleted_at: None,
            }
        };
        if change.iss != self.issuer
            || change.product != self.product
            || change.sub != subject
            || change.seq < 0
        {
            return Err(DinoError::Malformed("an answer about another account"));
        }
        change.deleted_ms().map_err(DinoError::Malformed)?;
        let terms = self
            .terms(&change.entitlements, now_ms())
            .map_err(DinoError::Malformed)?;
        self.commit(db, &change, &terms)
            .await
            .map_err(|_| DinoError::Database)
    }

    /// Asks about the accounts nothing is kept of (an ask at sign-in
    /// that failed, an account from before billing): how many were
    /// answered. Stops at the first failure that is not one account's.
    pub(crate) async fn ask_pending(&self, db: &Db) -> Result<usize, DinoError> {
        let subjects: Vec<String> = sql!(
            "SELECT a.subject FROM accounts a WHERE a.issuer=$1 AND a.disabled_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM billing_snapshots b
                WHERE b.issuer=a.issuer AND b.subject=a.subject AND b.product=$2)
            ORDER BY a.created_at LIMIT $3"
        )
        .bind(&self.issuer)
        .bind(&self.product)
        .bind(AT_ONCE)
        .scalars(db)
        .await
        .map_err(|_| DinoError::Database)?;
        let mut answered = 0;
        for subject in &subjects {
            match self.ask(db, subject).await {
                Ok(_) => answered += 1,
                Err(DinoError::Malformed(what)) => {
                    eprintln!("billing: asking about an account: Dino ID gave {what}; passed over");
                }
                Err(e) => return Err(e),
            }
        }
        if answered > 0 {
            eprintln!("billing: Dino ID answered about {answered} accounts not asked about yet");
        }
        Ok(answered)
    }

    /// Applies again the snapshots of the accounts whose quota is due to
    /// change (a period of their entitlement ended): how many.
    pub(crate) async fn settle(&self, db: &Db) -> sqlx::Result<usize> {
        let due: Vec<(Uuid, String)> = sql!(
            "SELECT a.id, a.subject FROM storage_accounts s JOIN accounts a ON a.id=s.account_id
            WHERE a.issuer=$1 AND s.quota_changes_at<=clock_timestamp() LIMIT $2"
        )
        .bind(&self.issuer)
        .bind(AT_ONCE)
        .fetch_all(db)
        .await?;
        for (account, subject) in &due {
            let mut tx = db.begin().await?;
            lock(&mut tx, &self.issuer, subject).await?;
            let kept: Option<(i64, String)> = sql!(
                "SELECT seq,snapshot FROM billing_snapshots
                WHERE issuer=$1 AND subject=$2 AND product=$3"
            )
            .bind(&self.issuer)
            .bind(subject)
            .bind(&self.product)
            .fetch_optional(&mut tx)
            .await?;
            match kept {
                Some((seq, snapshot)) => self.reapply(&mut tx, *account, seq, &snapshot).await?,
                None => {
                    sql!("UPDATE storage_accounts SET quota_changes_at=NULL WHERE account_id=$1")
                        .bind(*account)
                        .execute(&mut tx)
                        .await?;
                }
            }
            tx.commit().await?;
        }
        Ok(due.len())
    }

    /// Reads the feed from where it was left to its end, a page per
    /// transaction (with the place reached).
    pub(crate) async fn pull(&self, db: &Db) -> Result<Pulled, DinoError> {
        let mut pulled = Pulled::default();
        loop {
            let after: i64 =
                sql!("SELECT after_seq FROM billing_feed WHERE issuer=$1 AND product=$2")
                    .bind(&self.issuer)
                    .bind(&self.product)
                    .scalar_optional(db)
                    .await
                    .map_err(|_| DinoError::Database)?
                    .unwrap_or(0);
            let page = self.fetch(after).await?;
            if page.next < after || page.more && page.next == after {
                return Err(DinoError::Malformed("its next goes back"));
            }
            if page.changes.is_empty() && !page.more {
                return Ok(pulled);
            }
            let mut tx = db.begin().await.map_err(|_| DinoError::Database)?;
            let read = self.read_page(&mut tx, after, &page, &mut pulled).await?;
            if !read {
                // Another instance read this page meanwhile: on from where it got.
                continue;
            }
            tx.commit().await.map_err(|_| DinoError::Database)?;
            if !page.more {
                return Ok(pulled);
            }
        }
    }

    /// Applies one page and moves the place to its end, unless another
    /// instance moved it from `after` first (false).
    async fn read_page(
        &self,
        tx: &mut Tx,
        after: i64,
        page: &Page,
        pulled: &mut Pulled,
    ) -> Result<bool, DinoError> {
        let db = |_| DinoError::Database;
        sql!(
            "INSERT INTO billing_feed(issuer,product,after_seq) VALUES ($1,$2,0)
            ON CONFLICT (issuer,product) DO NOTHING"
        )
        .bind(&self.issuer)
        .bind(&self.product)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let at: i64 =
            sql!("SELECT after_seq FROM billing_feed WHERE issuer=$1 AND product=$2 FOR UPDATE")
                .bind(&self.issuer)
                .bind(&self.product)
                .scalar(&mut *tx)
                .await
                .map_err(db)?;
        if at != after {
            return Ok(false);
        }
        let mut tally = Pulled::default();
        for raw in &page.changes {
            let Ok(change) = Change::deserialize(raw) else {
                eprintln!("billing: feed: a change after seq {after} cannot be read; passed over");
                tally.refused += 1;
                continue;
            };
            if change.seq <= after || change.seq > page.next {
                return Err(DinoError::Malformed("a change outside its page"));
            }
            match self.check(&change) {
                Ok(None) => tally.ignored += 1,
                Err(why) => {
                    eprintln!("billing: feed: change {}: {why}; passed over", change.seq);
                    tally.refused += 1;
                }
                Ok(Some(terms)) => match self.apply(tx, &change, &terms).await.map_err(db)? {
                    Outcome::Applied => tally.applied += 1,
                    Outcome::Kept => tally.kept += 1,
                    Outcome::Stale => tally.stale += 1,
                    Outcome::Deleted => tally.deleted += 1,
                },
            }
        }
        sql!(
            "UPDATE billing_feed SET after_seq=$3, updated_at=now() WHERE issuer=$1 AND product=$2"
        )
        .bind(&self.issuer)
        .bind(&self.product)
        .bind(page.next)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        if !page.changes.is_empty() {
            eprintln!("billing: feed to seq {}: {tally}", page.next);
        }
        pulled.add(tally);
        Ok(true)
    }

    async fn fetch(&self, after: i64) -> Result<Page, DinoError> {
        let mut url = self.api.feed.clone();
        url.query_pairs_mut()
            .append_pair("after", &after.to_string())
            .append_pair("limit", &PAGE.to_string());
        match self.get(url, Duration::from_secs(30), PAGE_BYTES).await? {
            (200, body) => serde_json::from_slice(&body)
                .map_err(|_| DinoError::Malformed("an answer it cannot read")),
            (status, _) => Err(DinoError::Status(status)),
        }
    }

    /// GETs `url` as the billing client, waiting `timeout` at most: the
    /// status and the body (only of a 200 or a 404), `limit` bytes at most.
    async fn get(
        &self,
        url: reqwest::Url,
        timeout: Duration,
        limit: usize,
    ) -> Result<(u16, Vec<u8>), DinoError> {
        let api = &self.api;
        let mut response = api
            .http
            .get(url)
            .basic_auth(&api.client, Some(&api.secret))
            .header("accept", "application/json")
            .timeout(timeout)
            .send()
            .await
            .map_err(|_| DinoError::Network)?;
        match response.status().as_u16() {
            200 | 404 => {}
            429 => {
                let wait = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .unwrap_or(60)
                    .clamp(1, 3600);
                return Err(DinoError::Busy(Duration::from_secs(wait)));
            }
            status => return Err(DinoError::Status(status)),
        }
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| DinoError::Network)? {
            if body.len() + chunk.len() > limit {
                return Err(DinoError::Malformed("an answer too large"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok((status, body))
    }
}

/// A page of the feed.
#[derive(Deserialize)]
struct Page {
    changes: Vec<Value>,
    next: i64,
    more: bool,
}

/// What a read of the feed did.
#[derive(Default, Debug, PartialEq)]
pub(crate) struct Pulled {
    pub applied: usize,
    pub kept: usize,
    pub stale: usize,
    /// Accounts deleted.
    pub deleted: usize,
    /// Another product's.
    pub ignored: usize,
    /// Changes that could not be applied (each told in the log).
    pub refused: usize,
}
impl Pulled {
    fn add(&mut self, other: Self) {
        self.applied += other.applied;
        self.kept += other.kept;
        self.stale += other.stale;
        self.deleted += other.deleted;
        self.ignored += other.ignored;
        self.refused += other.refused;
    }
}
impl fmt::Display for Pulled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} applied, {} kept for a first sign-in, {} not newer, {} accounts deleted, \
             {} of another product, {} refused",
            self.applied, self.kept, self.stale, self.deleted, self.ignored, self.refused
        )
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum DinoError {
    Database,
    Network,
    Status(u16),
    /// 429: try again after this long.
    Busy(Duration),
    Malformed(&'static str),
}
impl fmt::Display for DinoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database => f.write_str("the database is unavailable"),
            Self::Network => f.write_str("Dino ID cannot be reached"),
            Self::Status(401) => {
                f.write_str("Dino ID refused ATOMD_DINO_BILLING_CLIENT and its secret (401)")
            }
            Self::Status(403) => f.write_str(
                "ATOMD_DINO_BILLING_CLIENT is not a client of ATOMD_DINO_PRODUCT in Dino ID (403)",
            ),
            Self::Status(status) => write!(f, "Dino ID answered {status}"),
            Self::Busy(wait) => write!(f, "Dino ID asks to wait {} s (429)", wait.as_secs()),
            Self::Malformed(what) => write!(f, "Dino ID gave {what}"),
        }
    }
}

/// How long to wait after `failures` failures in a row, the last `e`:
/// 30 s, doubled each time, ten minutes at most; longer if Dino ID asks.
fn backoff(failures: u32, e: &DinoError) -> Duration {
    let backoff = Duration::from_secs(15 << failures.min(6)).min(EVERY);
    match e {
        DinoError::Busy(wait) => backoff.max(*wait),
        _ => backoff,
    }
}

/// Reads the feed now and then every ten minutes (a minute either way,
/// so instances spread out); and every minute changes the quotas due to
/// change and asks about the accounts not asked about yet. Each waits
/// longer after each failure.
pub(crate) fn reconcile(auth: Arc<crate::auth::Auth>, billing: Arc<Billing>, db: Db) {
    let (feed_billing, feed_db) = (billing.clone(), db.clone());
    tokio::spawn(async move {
        let (billing, db) = (feed_billing, feed_db);
        let mut failures = 0u32;
        loop {
            let wait = match billing.pull(&db).await {
                Ok(pulled) => {
                    if pulled.deleted > 0 {
                        auth.ended(Uuid::nil());
                    }
                    failures = 0;
                    let mut jitter = [0u8; 2];
                    let _ = getrandom::fill(&mut jitter);
                    EVERY - Duration::from_secs(60)
                        + Duration::from_millis(u64::from(u16::from_be_bytes(jitter)) % 120_000)
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    let wait = backoff(failures, &e);
                    eprintln!("billing: feed: {e}; again in {} s", wait.as_secs());
                    wait
                }
            };
            tokio::time::sleep(wait).await;
        }
    });
    tokio::spawn(async move {
        let mut every = tokio::time::interval(TICK);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (mut failures, mut ask_after) = (0u32, tokio::time::Instant::now());
        loop {
            every.tick().await;
            if billing.settle(&db).await.is_err() {
                eprintln!("billing: quotas due to change: the database is unavailable");
            }
            if tokio::time::Instant::now() < ask_after {
                continue;
            }
            match billing.ask_pending(&db).await {
                Ok(_) => failures = 0,
                Err(e) => {
                    failures = failures.saturating_add(1);
                    let wait = backoff(failures, &e);
                    eprintln!(
                        "billing: asking about accounts not asked about yet: {e}; \
                         again in {} s at the earliest",
                        wait.as_secs()
                    );
                    ask_after = tokio::time::Instant::now() + wait;
                }
            }
        }
    });
}

/// `POST /v1/billing/hook`: one change from Dino ID. 204 once it is
/// committed (or passed over: another product's, or not newer); 401
/// without a valid signature, checked before the body is read; 400 for
/// a change that cannot be applied, which Dino ID sends again until it
/// gives up.
pub(crate) async fn hook(State(app): State<App>, uri: Uri, headers: HeaderMap, body: Bytes) -> S {
    let Some(billing) = app.auth.billing() else {
        return S::NOT_FOUND;
    };
    if uri.query().is_some() {
        return S::BAD_REQUEST;
    }
    let mut values = headers.get_all("x-dino-signature").iter();
    let header = match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    };
    if !billing.signed(header, &body, unix_now()) {
        billing.tell_refusal();
        return S::UNAUTHORIZED;
    }
    let Ok(change) = serde_json::from_slice::<Change>(&body) else {
        eprintln!("billing: hook: a signed body that is not a change; refused");
        return S::BAD_REQUEST;
    };
    let seq = change.seq;
    let terms = match billing.check(&change) {
        Ok(Some(terms)) => terms,
        Ok(None) => {
            eprintln!("billing: hook: change {seq} is another product's; passed over");
            return S::NO_CONTENT;
        }
        Err(why) => {
            eprintln!("billing: hook: change {seq}: {why}; refused");
            return S::BAD_REQUEST;
        }
    };
    let Ok(_turn) = billing.hooks.acquire().await else {
        return S::SERVICE_UNAVAILABLE;
    };
    // To its end even if Dino ID hangs up meanwhile (it waits ten seconds):
    // a large account's deletion would start over at each repeat.
    let (applying, db) = (billing.clone(), app.db.clone());
    let applied = tokio::spawn(async move { applying.commit(&db, &change, &terms).await }).await;
    let Ok(applied) = applied else {
        return S::SERVICE_UNAVAILABLE;
    };
    match applied {
        Ok(outcome) => {
            if outcome == Outcome::Deleted {
                app.auth.ended(Uuid::nil());
            }
            eprintln!("billing: hook: change {seq} {outcome}");
            S::NO_CONTENT
        }
        Err(e) => {
            eprintln!("billing: hook: change {seq} not applied: the database is unavailable");
            unavailable(e)
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! What tests reach of the module.
    use super::*;

    pub fn sign(secret: &str, body: &str, t: u64) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{t}.{body}").as_bytes());
        format!("t={t}, v1={}", hex::encode(mac.finalize().into_bytes()))
    }

    pub fn now() -> u64 {
        unix_now()
    }

    pub fn signed(billing: &Billing, header: Option<&str>, body: &[u8], now: u64) -> bool {
        billing.signed(header, body, now)
    }

    pub fn feed_url(billing: &Billing) -> &str {
        billing.api.feed.as_str()
    }
}
