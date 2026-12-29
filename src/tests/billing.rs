//! Storage from Dino ID entitlements: hooks signed or not, changes
//! repeated and out of order, a snapshot before the account, read-only
//! accounts, another product's changes, the changes feed (a local
//! stand-in for Dino ID's) read page by page from where it was left,
//! Dino ID asked about accounts at first sight (and again while it
//! cannot be reached), and quotas that change when a period ends.
use super::*;
use crate::billing::testing::{feed_url, now, sign, signed};
use auth::Quota;
use axum::extract::{Query, State as Shared};
use std::{collections::HashMap, sync::Mutex};

const SECRET: &str = "hook-secret-0123456789abcdefghijklmnopqrstu";
const CLIENT: &str = "atomd-sync";
const CLIENT_SECRET: &str = "feed-secret-0123456789";

fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |name| map.get(name).cloned()
}

const ALL: [(&str, &str); 4] = [
    ("ATOMD_DINO_PRODUCT", "atomd"),
    ("ATOMD_DINO_BILLING_HOOK_SECRET", SECRET),
    ("ATOMD_DINO_BILLING_CLIENT", CLIENT),
    ("ATOMD_DINO_BILLING_CLIENT_SECRET", CLIENT_SECRET),
];

fn billing_with(issuer: &str, pairs: &[(&str, &str)]) -> Arc<crate::billing::Billing> {
    Arc::new(
        crate::billing::from_vars(vars(pairs), Some(issuer))
            .unwrap()
            .unwrap(),
    )
}

fn dino(issuer: &str, quota: Quota) -> auth::Dino {
    auth::Dino {
        issuer: oidc::Issuer::new(
            issuer.into(),
            "http://127.0.0.1:8787".into(),
            "atomd-app".into(),
        )
        .unwrap(),
        quota,
    }
}

#[test]
fn billing_settings() {
    let issuer = Some("https://id.dinoai.fun/api/auth");
    assert!(
        crate::billing::from_vars(vars(&[]), issuer)
            .unwrap()
            .is_none()
    );
    assert!(
        crate::billing::from_vars(vars(&[]), None)
            .unwrap()
            .is_none()
    );
    // Blank is unset.
    assert!(
        crate::billing::from_vars(vars(&[("ATOMD_DINO_PRODUCT", " ")]), None)
            .unwrap()
            .is_none()
    );
    let refused = |pairs: &[(&str, &str)], issuer: Option<&str>| {
        let error = crate::billing::from_vars(vars(pairs), issuer)
            .err()
            .unwrap();
        for (_, value) in ALL.iter().skip(1) {
            assert!(!error.contains(value), "a secret in {error}");
        }
        error
    };
    // Some set, not all: refused, naming what is missing.
    let error = refused(&ALL[..3], issuer);
    assert!(
        error.contains("not set: ATOMD_DINO_BILLING_CLIENT_SECRET"),
        "{error}"
    );
    let error = refused(&[("ATOMD_BILLING_GRACE_DAYS", "3")], issuer);
    assert!(error.contains("not set: ATOMD_DINO_PRODUCT"), "{error}");
    // Only with sign-in by Dino ID.
    let error = refused(&ALL, None);
    assert!(error.contains("ATOMD_SIGN_IN=dino"), "{error}");
    let with = |extra: (&'static str, &'static str)| {
        let mut pairs = ALL.to_vec();
        pairs.retain(|(k, _)| *k != extra.0);
        pairs.push(extra);
        pairs
    };
    for bad in [
        ("ATOMD_BILLING_GRACE_DAYS", "-1"),
        ("ATOMD_BILLING_GRACE_DAYS", "366"),
        ("ATOMD_BILLING_GRACE_DAYS", "a week"),
        ("ATOMD_DINO_SYNC_ENTITLEMENT", "Sync"),
        ("ATOMD_DINO_PRODUCT", "-atomd"),
        ("ATOMD_DINO_BILLING_HOOK_SECRET", "short"),
    ] {
        refused(&with(bad), issuer);
    }
    // A feed over plain http only on this machine.
    refused(&ALL, Some("http://id.example.com/api/auth"));
    let local = crate::billing::from_vars(vars(&ALL), Some("http://127.0.0.1:9/api/auth"))
        .unwrap()
        .unwrap();
    assert_eq!(
        feed_url(&local),
        "http://127.0.0.1:9/api/products/atomd/entitlement-changes"
    );
    let on = crate::billing::from_vars(vars(&with(("ATOMD_BILLING_GRACE_DAYS", "0"))), issuer)
        .unwrap()
        .unwrap();
    assert_eq!(
        feed_url(&on),
        "https://id.dinoai.fun/api/products/atomd/entitlement-changes"
    );
}

#[test]
fn hook_signatures() {
    let billing = billing_with("https://id.dinoai.fun/api/auth", &ALL);
    let body = br#"{"seq":1}"#;
    let t = now();
    let good = sign(SECRET, r#"{"seq":1}"#, t);
    assert!(signed(&billing, Some(&good), body, t));
    assert!(signed(&billing, Some(&good), body, t + 300));
    assert!(!signed(&billing, Some(&good), body, t + 301), "stale");
    assert!(!signed(&billing, Some(&good), body, t - 301), "ahead");
    assert!(!signed(&billing, None, body, t), "missing");
    assert!(
        !signed(&billing, Some(&good), br#"{"seq":2}"#, t),
        "another body"
    );
    let other = sign(
        "another-secret-0123456789abcdefghijklmnop",
        r#"{"seq":1}"#,
        t,
    );
    assert!(!signed(&billing, Some(&other), body, t), "another secret");
    let (stamp, mac) = good.split_once(", ").unwrap();
    assert!(signed(&billing, Some(&format!("{stamp},{mac}")), body, t));
    for bad in [
        String::new(),
        stamp.to_owned(),
        mac.to_owned(),
        format!("{stamp}, {stamp}, {mac}"),
        format!("{stamp}, v1={}", &mac[3..66]),
        format!("{stamp}, v1=zz{}", &mac[5..]),
        format!("{stamp}, {mac}, x=1"),
        good.replace("t=", "t=-"),
    ] {
        assert!(!signed(&billing, Some(&bad), body, t), "{bad}");
    }
}

/// A stand-in for Dino ID's changes feed: its changes in pages of two
/// (whatever limit is asked), for one client of product atomd; and its
/// answers about one account.
#[derive(Clone, Default)]
struct Feed {
    changes: Arc<Mutex<Vec<Value>>>,
    /// The `after` of each request it answered.
    asked: Arc<Mutex<Vec<i64>>>,
    busy: Arc<Mutex<bool>>,
    /// What it answers about a subject: 404 unknown_subject unless set.
    answers: Arc<Mutex<HashMap<String, (StatusCode, Value)>>>,
    /// The subjects it was asked about, in order.
    questions: Arc<Mutex<Vec<String>>>,
    /// Down: 503 to every question.
    down: Arc<Mutex<bool>>,
}
impl Feed {
    fn answer(&self, subject: &str, status: StatusCode, body: Value) {
        let answer = (status, body);
        self.answers
            .lock()
            .unwrap()
            .insert(subject.to_owned(), answer);
    }
    fn times_asked(&self, subject: &str) -> usize {
        let questions = self.questions.lock().unwrap();
        questions.iter().filter(|s| *s == subject).count()
    }
}

/// Refused unless as the billing client of product atomd.
fn refused(product: &str, headers: &HeaderMap) -> Option<StatusCode> {
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("{CLIENT}:{CLIENT_SECRET}"))
    );
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(basic.as_str()) {
        return Some(StatusCode::UNAUTHORIZED);
    }
    (product != "atomd").then_some(StatusCode::FORBIDDEN)
}

async fn entitlements_of(
    Shared(feed): Shared<Feed>,
    axum::extract::Path((product, subject)): axum::extract::Path<(String, String)>,
    headers: HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if let Some(status) = refused(&product, &headers) {
        return status.into_response();
    }
    if *feed.down.lock().unwrap() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    feed.questions.lock().unwrap().push(subject.clone());
    let answer = feed.answers.lock().unwrap().get(&subject).cloned();
    let (status, body) =
        answer.unwrap_or((StatusCode::NOT_FOUND, json!({"error": "unknown_subject"})));
    (status, axum::Json(body)).into_response()
}

async fn feed_page(
    Shared(feed): Shared<Feed>,
    axum::extract::Path(product): axum::extract::Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if let Some(status) = refused(&product, &headers) {
        return status.into_response();
    }
    if std::mem::take(&mut *feed.busy.lock().unwrap()) {
        return (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "7")]).into_response();
    }
    let after: i64 = query["after"].parse().unwrap();
    let limit: usize = query["limit"].parse().unwrap();
    assert!((1..=1000).contains(&limit));
    feed.asked.lock().unwrap().push(after);
    let changes = feed.changes.lock().unwrap();
    let left: Vec<&Value> = changes
        .iter()
        .filter(|c| c["seq"].as_i64().unwrap() > after)
        .collect();
    let page: Vec<&Value> = left.iter().take(limit.min(2)).copied().collect();
    let next = page.last().map_or(after, |c| c["seq"].as_i64().unwrap());
    axum::Json(json!({"changes": page, "next": next, "more": left.len() > page.len()}))
        .into_response()
}

async fn hook(app: &Router, body: &str, signature: Option<String>) -> u16 {
    let mut req = Request::post("/v1/billing/hook").header("content-type", "application/json");
    if let Some(signature) = signature {
        req = req.header("x-dino-signature", signature);
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    response.status().as_u16()
}

/// Sends `change` as Dino ID does: signed now.
async fn push(app: &Router, change: &Value) -> u16 {
    let body = change.to_string();
    hook(app, &body, Some(sign(SECRET, &body, now()))).await
}

fn change(issuer: &str, seq: i64, sub: &str, entitlements: Value) -> Value {
    json!({"seq": seq, "iss": issuer, "sub": sub, "product": "atomd",
        "entitlements": entitlements, "changedAt": "2026-12-23T00:00:00.000Z"})
}

/// Entitlements with sync: so many bytes, until then (null: for good).
fn sync(bytes: Value, until: Value) -> Value {
    json!([{"key": "pro", "until": null},
        {"key": "sync", "until": until, "params": {"storageBytes": bytes, "devices": 5}}])
}

fn ms(time: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(time)
        .unwrap()
        .timestamp_millis()
}

/// Milliseconds since 1970 as Dino ID writes a time.
fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .unwrap()
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Sync of so many bytes from one period to the next, for good after
/// the last: `[(from, bytes), …]`.
fn periods(of: &[(i64, i64)]) -> Value {
    let periods: Vec<Value> = of
        .iter()
        .enumerate()
        .map(|(i, (from, bytes))| {
            let until = of.get(i + 1).map(|(next, _)| iso(*next));
            // `renews` (an App Store subscription's end) is Dino ID's to
            // say and the app's to read: passed over here.
            json!({"from": iso(*from), "until": until, "params": {"storageBytes": bytes},
                   "renews": until.is_some()})
        })
        .collect();
    let now = of.last().unwrap().1;
    json!([{"key": "sync", "until": null, "params": {"storageBytes": now}, "periods": periods}])
}

/// When `subject`'s quota is due to change (milliseconds).
async fn changes_at(db: &Db, issuer: &str, subject: &str) -> Option<i64> {
    sql!(
        "SELECT floor(extract(epoch FROM s.quota_changes_at)*1000)::bigint
        FROM storage_accounts s JOIN accounts a ON a.id=s.account_id
        WHERE a.issuer=$1 AND a.subject=$2"
    )
    .bind(issuer)
    .bind(subject)
    .scalar_optional::<Option<i64>>(db)
    .await
    .unwrap()
    .flatten()
}

/// `subject`'s quota and writable-until (milliseconds), or None without
/// storage (or an account).
async fn storage_of(db: &Db, issuer: &str, subject: &str) -> Option<(Option<i64>, Option<i64>)> {
    sql!(
        "SELECT s.quota_bytes, floor(extract(epoch FROM s.writable_until)*1000)::bigint
        FROM storage_accounts s JOIN accounts a ON a.id=s.account_id
        WHERE a.issuer=$1 AND a.subject=$2"
    )
    .bind(issuer)
    .bind(subject)
    .fetch_optional(db)
    .await
    .unwrap()
}

async fn kept(db: &Db, subject: &str) -> Option<i64> {
    sql!("SELECT seq FROM billing_snapshots WHERE subject=$1 AND product='atomd'")
        .bind(subject)
        .scalar_optional(db)
        .await
        .unwrap()
}

/// `subject`'s Dino ID token, issued at `ms` (milliseconds since 1970).
fn token_of(subject: &str, ms: i64) -> crate::oidc::Verified {
    crate::oidc::Verified {
        subject: subject.into(),
        issued: Some((ms / 1000).try_into().unwrap()),
    }
}

/// Signs `subject` in as the exchange does (the Dino ID token aside):
/// a device session's access token.
async fn sign_in(db: &Db, dino: &auth::Dino, subject: &str) -> String {
    let who = token_of(subject, now_ms() + 2000);
    let (mut tx, device) = auth::signed_in(db, dino, &who, None).await.unwrap();
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).unwrap();
    let token = hex::encode(bytes);
    sql!(
        "INSERT INTO login_sessions(access_hash,refresh_hash,device_id,access_until,refresh_until)
        VALUES ($1,$2,$3,now()+interval '1 hour',now()+interval '1 hour')"
    )
    .bind(token_hash(&token))
    .bind(token_hash(&format!("refresh {token}")))
    .bind(device)
    .execute(&mut tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    token
}

#[tokio::test]
async fn sqlite_billing() {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).unwrap();
    let dir = env::temp_dir().join(format!("atomd-billing-{}", hex::encode(bytes)));
    let url = format!("sqlite://{}", dir.join("sync.db").display());
    let db = Db::Lite(db::open_sqlite(&url).await.unwrap());
    migrate::run(&db).await.unwrap();
    let files = dir.join("files");
    std::fs::create_dir_all(&files).unwrap();
    scenario(db, &files).await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Everything above on `db` (SQLite, or a PostgreSQL schema of its own),
/// files under `root`.
pub(super) async fn scenario(db: Db, root: &Path) {
    let feed = Feed::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stand_in = Router::new()
        .route(
            "/api/products/{product}/entitlement-changes",
            get(feed_page),
        )
        .route(
            "/api/products/{product}/entitlements/{subject}",
            get(entitlements_of),
        )
        .with_state(feed.clone());
    let feed_task = tokio::spawn(async move { axum::serve(listener, stand_in).await.unwrap() });
    let issuer = format!("http://127.0.0.1:{port}/api/auth");
    let iss = issuer.as_str();
    let billing = billing_with(iss, &ALL);
    let signs_in = dino(iss, Quota::Billing(billing.clone()));
    let server = App {
        events: events::Hub::default(),
        push: None,
        db: db.clone(),
        storage: storage::Storage::disk(root.to_owned()),
        transfer: objects::Transfer::DEFAULT,
        auth: Arc::new(auth::Auth::dino(dino(iss, Quota::Billing(billing.clone())))),
    };
    let app = router(server.clone());

    // Without a valid signature, nothing is read.
    let first = change(iss, 10, "early", sync(json!(5000), Value::Null)).to_string();
    let t = now();
    assert_eq!(hook(&app, &first, None).await, 401, "missing");
    let other = "another-secret-0123456789abcdefghijklmnop";
    assert_eq!(hook(&app, &first, Some(sign(other, &first, t))).await, 401);
    let stale = Some(sign(SECRET, &first, t - 400));
    assert_eq!(hook(&app, &first, stale).await, 401, "stale");
    let tampered = first.replace("5000", "5000000");
    assert_eq!(
        hook(&app, &tampered, Some(sign(SECRET, &first, t))).await,
        401
    );
    assert_eq!(hook(&app, &first, Some("t=1, v1=00".into())).await, 401);
    assert_eq!(kept(&db, "early").await, None);
    let huge = "x".repeat(crate::billing::HOOK_BODY + 1);
    assert_eq!(hook(&app, &huge, Some(sign(SECRET, &huge, t))).await, 413);

    // Before the account: kept. Older and repeated: nothing done.
    assert_eq!(push(&app, &first.parse().unwrap()).await, 204);
    assert_eq!(kept(&db, "early").await, Some(10));
    assert_eq!(storage_of(&db, iss, "early").await, None);
    let older = change(iss, 9, "early", json!([]));
    assert_eq!(push(&app, &older).await, 204);
    let repeated = change(iss, 10, "early", json!([]));
    assert_eq!(push(&app, &repeated).await, 204);
    assert_eq!(kept(&db, "early").await, Some(10));
    // The first sign-in applies it: 5000 bytes for good. Dino ID, asked,
    // says nothing newer.
    let early = sign_in(&db, &signs_in, "early").await;
    assert_eq!(feed.times_asked("early"), 1);
    assert_eq!(
        storage_of(&db, iss, "early").await,
        Some((Some(5000), None))
    );
    let usage = storage(&app, &early).await;
    assert_eq!(usage["quotaBytes"], "5000");
    assert_eq!(usage["writableUntilMs"], Value::Null);
    // Signing in again changes nothing.
    sign_in(&db, &signs_in, "early").await;
    assert_eq!(
        storage_of(&db, iss, "early").await,
        Some((Some(5000), None))
    );

    // An account signed in before any change: Dino ID asked, which knows
    // it not (no entitlements: no storage, read-only), then the
    // entitlement's bytes until its end and seven days more.
    let owner = sign_in(&db, &signs_in, "paid").await;
    assert_eq!(feed.times_asked("paid"), 1);
    assert_eq!(kept(&db, "paid").await, Some(0));
    assert_eq!(storage_of(&db, iss, "paid").await, None);
    let (status, _) = call(&app, "/v1/vaults", &owner, Some(payload(&"0a".repeat(16)))).await;
    assert_eq!(status, 403);
    let until = json!("2027-01-01T00:00:00.000Z");
    let paid = change(iss, 11, "paid", sync(json!(200_000), until));
    assert_eq!(push(&app, &paid).await, 204);
    let grace_end = ms("2027-01-08T00:00:00Z");
    assert_eq!(
        storage_of(&db, iss, "paid").await,
        Some((Some(200_000), Some(grace_end)))
    );
    let usage = storage(&app, &owner).await;
    assert_eq!(usage["quotaBytes"], "200000");
    assert_eq!(usage["writableUntilMs"], grace_end.to_string());
    assert_eq!(usage["expired"], false);
    // For good.
    let forever = change(iss, 12, "paid", sync(json!(300_000), Value::Null));
    assert_eq!(push(&app, &forever).await, 204);
    assert_eq!(
        storage_of(&db, iss, "paid").await,
        Some((Some(300_000), None))
    );
    // No byte count: the quota stays, the end follows.
    for (seq, bytes) in [(13, json!("lots")), (14, json!(-1)), (15, json!(1.5))] {
        let odd = change(iss, seq, "paid", sync(bytes, json!("2027-01-01T00:00:00Z")));
        assert_eq!(push(&app, &odd).await, 204);
        assert_eq!(
            storage_of(&db, iss, "paid").await,
            Some((Some(300_000), Some(grace_end)))
        );
    }
    let forever = change(iss, 16, "paid", sync(json!(300_000), Value::Null));
    assert_eq!(push(&app, &forever).await, 204);

    // A vault with a file in it, written while the account may write.
    let (status, body) = call(&app, "/v1/vaults", &owner, Some(payload(&"0b".repeat(16)))).await;
    assert_eq!(status, 201);
    let vault: Value = serde_json::from_slice(&body).unwrap();
    let vault = vault["id"].as_str().unwrap().to_owned();
    let key = format!("objects/ab/{:062x}", 1);
    assert_eq!(
        transfer::store(&app, &vault, &owner, &key, vec![7; 100]).await,
        201
    );

    // Sync gone: read-only at once. Writes refused; reading, listing and
    // signing in go on; the quota and the files stay.
    let lapsed = change(iss, 17, "paid", json!([{"key": "pro", "until": null}]));
    assert_eq!(push(&app, &lapsed).await, 204);
    let (quota, until) = storage_of(&db, iss, "paid").await.unwrap();
    assert_eq!(quota, Some(300_000));
    let since = until.unwrap();
    let usage = storage(&app, &owner).await;
    assert_eq!(usage["expired"], true);
    assert_eq!(usage["writableUntilMs"], since.to_string());
    assert_eq!(usage["usedBytes"], "100");
    let key2 = format!("objects/ab/{:062x}", 2);
    assert_eq!(
        transfer::store(&app, &vault, &owner, &key2, vec![8; 100]).await,
        403
    );
    let (status, _) = call(&app, "/v1/vaults", &owner, Some(payload(&"0c".repeat(16)))).await;
    assert_eq!(status, 403);
    assert_eq!(register(&app, &vault, &owner, 1).await.0, 403);
    let phone = sign_in(&db, &signs_in, "paid").await;
    for token in [&owner, &phone] {
        assert_eq!(
            transfer::fetch(&app, &vault, token, &key).await,
            (200, vec![7; 100])
        );
        let (status, body) = call(&app, "/v1/vaults", token, None).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        let entries = format!("/v1/vaults/{vault}/entries?prefix=objects/");
        assert_eq!(call(&app, &entries, token, None).await.0, 200);
        assert_eq!(state(&app, &vault, token, "").await.0, 200);
        assert_eq!(call(&app, "/v1/session", token, None).await.0, 200);
    }
    // Lapsed again later: read-only since the first time.
    let again = change(iss, 18, "paid", json!([]));
    assert_eq!(push(&app, &again).await, 204);
    assert_eq!(
        storage_of(&db, iss, "paid").await,
        Some((quota, Some(since)))
    );

    // A device signed in adds another by a code, without Dino ID: the same
    // account's, once, named the vault it is to be added to.
    let made = json!({"vault": vault});
    let (status, body) = call(&app, "/v1/session/codes", &owner, Some(made)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let made: Value = serde_json::from_slice(&body).unwrap();
    let code = made["code"].as_str().unwrap().replace('-', "");
    let exchange = "/v1/session/exchange";
    let (status, body) = call(&app, exchange, &code, Some(json!({}))).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let tablet: Value = serde_json::from_slice(&body).unwrap();
    let tablet = tablet["accessToken"].as_str().unwrap().to_owned();
    let at = format!("/v1/session/codes/{}", made["id"].as_str().unwrap());
    let seen: Value = serde_json::from_slice(&call(&app, &at, &tablet, None).await.1).unwrap();
    assert_eq!(seen["vault"], vault.as_str());
    assert_eq!(call(&app, exchange, &code, Some(json!({}))).await.0, 401);
    let never = "0123456789ABCDEF";
    assert_eq!(call(&app, exchange, never, Some(json!({}))).await.0, 401);

    // Bought again: writable. The lapse arriving late changes nothing.
    let renewed = change(iss, 19, "paid", sync(json!(300_000), Value::Null));
    assert_eq!(push(&app, &renewed).await, 204);
    assert_eq!(push(&app, &lapsed).await, 204);
    assert_eq!(
        storage_of(&db, iss, "paid").await,
        Some((Some(300_000), None))
    );
    assert_eq!(
        transfer::store(&app, &vault, &owner, &key2, vec![8; 100]).await,
        201
    );

    // Another product's: passed over. Another issuer's or one that
    // cannot be read: refused.
    let mut dinox = change(iss, 20, "paid", json!([]));
    dinox["product"] = json!("dinox");
    assert_eq!(push(&app, &dinox).await, 204);
    assert_eq!(kept(&db, "paid").await, Some(19));
    assert_eq!(
        storage_of(&db, iss, "paid").await,
        Some((Some(300_000), None))
    );
    let foreign = change("https://id.example.com/api/auth", 21, "paid", json!([]));
    assert_eq!(push(&app, &foreign).await, 400);
    let unread = change(iss, 21, "paid", sync(json!(1), json!("tomorrow")));
    assert_eq!(push(&app, &unread).await, 400);
    let no_subject = change(iss, 21, "", json!([]));
    assert_eq!(push(&app, &no_subject).await, 400);
    let body = r#"{"seq":21}"#;
    assert_eq!(hook(&app, body, Some(sign(SECRET, body, now()))).await, 400);
    assert_eq!(kept(&db, "paid").await, Some(19));

    // Billing off: no hook.
    let off = router(App {
        auth: Arc::new(auth::Auth::dino(dino(iss, Quota::Fixed(Some(1000))))),
        ..server.clone()
    });
    assert_eq!(push(&off, &renewed).await, 404);
    let codes = router(App {
        auth: Arc::new(auth::Auth::codes(auth::Codes { quota: None })),
        ..server.clone()
    });
    assert_eq!(push(&codes, &renewed).await, 404);

    // The feed: pages of two, from where it was left, as this client.
    dinox["seq"] = json!(32);
    *feed.changes.lock().unwrap() = vec![
        change(iss, 30, "feed-only", sync(json!(7000), Value::Null)),
        change(iss, 31, "paid", json!([])),
        dinox,
        json!({"seq": 33, "something": "else"}),
        change(iss, 34, "paid", sync(json!(9000), Value::Null)),
        change(
            iss,
            35,
            "early",
            sync(json!(6000), json!("2027-03-01T00:00:00Z")),
        ),
        change(iss, 36, "paid", json!([])),
        change(iss, 37, "paid", sync(json!(9001), Value::Null)),
    ];
    let wrong = billing_with(
        iss,
        &[
            ALL[0],
            ALL[1],
            ALL[2],
            ("ATOMD_DINO_BILLING_CLIENT_SECRET", "wrong"),
        ],
    );
    assert_eq!(
        wrong.pull(&db).await,
        Err(crate::billing::DinoError::Status(401))
    );
    *feed.busy.lock().unwrap() = true;
    assert_eq!(
        billing.pull(&db).await,
        Err(crate::billing::DinoError::Busy(Duration::from_secs(7)))
    );
    let pulled = billing.pull(&db).await.unwrap();
    assert_eq!(
        pulled,
        crate::billing::Pulled {
            applied: 5,
            kept: 1,
            stale: 0,
            deleted: 0,
            ignored: 1,
            refused: 1,
        }
    );
    assert_eq!(*feed.asked.lock().unwrap(), [0, 31, 33, 35]);
    assert_eq!(kept(&db, "feed-only").await, Some(30));
    assert_eq!(storage_of(&db, iss, "paid").await, Some((Some(9001), None)));
    assert_eq!(
        storage_of(&db, iss, "early").await,
        Some((Some(6000), Some(ms("2027-03-08T00:00:00Z"))))
    );
    // The place is kept: read again (another process, say), from there.
    let restarted = billing_with(iss, &ALL);
    assert_eq!(
        restarted.pull(&db).await,
        Ok(crate::billing::Pulled::default())
    );
    assert_eq!(feed.asked.lock().unwrap().last(), Some(&37));
    feed.changes
        .lock()
        .unwrap()
        .push(change(iss, 38, "paid", json!([])));
    assert_eq!(restarted.pull(&db).await.unwrap().applied, 1);
    assert_eq!(feed.asked.lock().unwrap().last(), Some(&37));
    assert!(storage_of(&db, iss, "paid").await.unwrap().1.is_some());
    // A push of a change the feed brought already: nothing done.
    let late = change(iss, 37, "paid", sync(json!(9001), Value::Null));
    assert_eq!(push(&app, &late).await, 204);
    assert!(storage_of(&db, iss, "paid").await.unwrap().1.is_some());
    // Kept for a first sign-in from the feed as from a hook.
    sign_in(&db, &signs_in, "feed-only").await;
    assert_eq!(
        storage_of(&db, iss, "feed-only").await,
        Some((Some(7000), None))
    );
    assert_eq!(feed.times_asked("feed-only"), 1);

    first_sight(&db, &app, iss, &feed, &billing, &signs_in).await;
    periods_end(&db, &app, iss, &billing, &signs_in).await;
    deleted(&db, &server, &app, iss, &feed, &signs_in).await;
    feed_task.abort();
}

const FREE: i64 = 200_000_000;
const PAID: i64 = 50_000_000_000;

/// Dino ID asked about accounts nothing is kept of: at their first
/// sign-in, and again (every minute) while it cannot be reached.
async fn first_sight(
    db: &Db,
    app: &Router,
    iss: &str,
    feed: &Feed,
    billing: &crate::billing::Billing,
    signs_in: &auth::Dino,
) {
    use crate::billing::{DinoError, Outcome};
    let answer = |seq: i64, sub: &str, entitlements: Value| {
        json!({"seq": seq, "iss": iss, "sub": sub, "product": "atomd",
            "entitlements": entitlements, "changedAt": "2026-12-23T00:00:00.000Z"})
    };
    let day = 86_400_000;
    let free = periods(&[(ms("2026-12-23T00:00:00Z"), FREE)]);
    // The free storage Dino ID grants at a first use, in the answer.
    feed.answer("fresh", StatusCode::OK, answer(40, "fresh", free.clone()));
    let fresh = sign_in(db, signs_in, "fresh").await;
    assert_eq!(kept(db, "fresh").await, Some(40));
    assert_eq!(storage_of(db, iss, "fresh").await, Some((Some(FREE), None)));
    assert_eq!(changes_at(db, iss, "fresh").await, None);
    assert_eq!(storage(app, &fresh).await["quotaBytes"], FREE.to_string());
    // Asked at every sign-in; the same answer changes nothing.
    sign_in(db, signs_in, "fresh").await;
    assert_eq!(feed.times_asked("fresh"), 2);
    assert_eq!(storage_of(db, iss, "fresh").await, Some((Some(FREE), None)));

    // No change yet (seq 0): kept all the same, so the minutely task
    // does not ask.
    feed.answer("zero", StatusCode::OK, answer(0, "zero", json!([])));
    sign_in(db, signs_in, "zero").await;
    assert_eq!(kept(db, "zero").await, Some(0));
    assert_eq!(storage_of(db, iss, "zero").await, None);
    assert_eq!(billing.ask_pending(db).await, Ok(0));
    assert_eq!(feed.times_asked("zero"), 1);
    // The first change after it applies.
    let past = periods(&[(now_ms() - 2 * day, PAID), (now_ms() - day, FREE)]);
    assert_eq!(push(app, &change(iss, 41, "zero", past)).await, 204);
    assert_eq!(storage_of(db, iss, "zero").await, Some((Some(FREE), None)));

    // A 404 that is not unknown_subject is no answer; nor one about
    // another account or that cannot be read.
    feed.answer("lost", StatusCode::NOT_FOUND, json!({"error": "not_found"}));
    assert_eq!(billing.ask(db, "lost").await, Err(DinoError::Status(404)));
    feed.answer("lost", StatusCode::OK, answer(3, "someone-else", json!([])));
    assert!(matches!(
        billing.ask(db, "lost").await,
        Err(DinoError::Malformed(_))
    ));
    let out_of_order = periods(&[(now_ms(), FREE), (now_ms() - day, PAID)]);
    feed.answer("lost", StatusCode::OK, answer(3, "lost", out_of_order));
    assert!(matches!(
        billing.ask(db, "lost").await,
        Err(DinoError::Malformed(_))
    ));
    assert_eq!(kept(db, "lost").await, None);
    // Before the account: kept for its first sign-in.
    feed.answer("lost", StatusCode::OK, answer(3, "lost", free.clone()));
    assert_eq!(billing.ask(db, "lost").await, Ok(Outcome::Kept));

    // Dino ID down: the sign-in goes on, read-only, nothing kept.
    *feed.down.lock().unwrap() = true;
    let down = sign_in(db, signs_in, "down").await;
    assert_eq!(kept(db, "down").await, None);
    assert_eq!(storage_of(db, iss, "down").await, None);
    let (status, _) = call(app, "/v1/vaults", &down, Some(payload(&"0d".repeat(16)))).await;
    assert_eq!(status, 403);
    assert_eq!(billing.ask_pending(db).await, Err(DinoError::Status(503)));
    // Back: asked again (the minutely task), and writable.
    *feed.down.lock().unwrap() = false;
    feed.answer("down", StatusCode::OK, answer(42, "down", free));
    assert_eq!(billing.ask_pending(db).await, Ok(1));
    assert_eq!(kept(db, "down").await, Some(42));
    assert_eq!(storage_of(db, iss, "down").await, Some((Some(FREE), None)));
    let (status, _) = call(app, "/v1/vaults", &down, Some(payload(&"0d".repeat(16)))).await;
    assert_eq!(status, 201);
    assert_eq!(billing.ask_pending(db).await, Ok(0));
    assert_eq!(feed.times_asked("down"), 1);
}

/// Paid 50 GB until a time, then 200 MB for good: the quota changes
/// when the time comes, with no change from Dino ID.
async fn periods_end(
    db: &Db,
    app: &Router,
    iss: &str,
    billing: &crate::billing::Billing,
    signs_in: &auth::Dino,
) {
    let token = sign_in(db, signs_in, "fresh").await;
    // On a whole second: PostgreSQL and SQLite keep it alike.
    let ends = (now_ms() / 1000 + 2) * 1000;
    let paid_then_free = periods(&[(now_ms() - 86_400_000, PAID), (ends, FREE)]);
    assert_eq!(
        push(app, &change(iss, 50, "fresh", paid_then_free)).await,
        204
    );
    assert_eq!(storage_of(db, iss, "fresh").await, Some((Some(PAID), None)));
    assert_eq!(changes_at(db, iss, "fresh").await, Some(ends));
    assert_eq!(billing.settle(db).await.unwrap(), 0, "not yet");
    tokio::time::sleep(Duration::from_millis(
        (ends - now_ms() + 50).max(0).try_into().unwrap(),
    ))
    .await;
    assert_eq!(billing.settle(db).await.unwrap(), 1);
    assert_eq!(storage_of(db, iss, "fresh").await, Some((Some(FREE), None)));
    assert_eq!(changes_at(db, iss, "fresh").await, None);
    assert_eq!(storage(app, &token).await["quotaBytes"], FREE.to_string());
    assert_eq!(billing.settle(db).await.unwrap(), 0);
}

/// How many rows of every table name the account: by its ID, a device's
/// or a vault's.
async fn rows_of(db: &Db, account: Uuid) -> i64 {
    sql!(
        "SELECT (SELECT count(*) FROM accounts WHERE id=$1)
        + (SELECT count(*) FROM devices WHERE account_id=$1)
        + (SELECT count(*) FROM storage_accounts WHERE account_id=$1)
        + (SELECT count(*) FROM vaults WHERE billing_account_id=$1)
        + (SELECT count(*) FROM vault_members WHERE account_id=$1)
        + (SELECT count(*) FROM vault_heads WHERE account_id=$1)
        + (SELECT count(*) FROM login_codes WHERE account_id=$1)
        + (SELECT count(*) FROM vault_read_keys WHERE account_id=$1)
        + (SELECT count(*) FROM download_days WHERE owner=$1)"
    )
    .bind(account)
    .scalar(db)
    .await
    .unwrap()
}

/// The rows of each table a vault or a device brings, in all.
async fn rows_in_all(db: &Db) -> [i64; 14] {
    let mut counts = [0; 14];
    for (count, query) in counts.iter_mut().zip([
        sql!("SELECT count(*) FROM accounts"),
        sql!("SELECT count(*) FROM devices"),
        sql!("SELECT count(*) FROM storage_accounts"),
        sql!("SELECT count(*) FROM vaults"),
        sql!("SELECT count(*) FROM vault_members"),
        sql!("SELECT count(*) FROM vault_heads"),
        sql!("SELECT count(*) FROM vault_records"),
        sql!("SELECT count(*) FROM vault_removed_devices"),
        sql!("SELECT count(*) FROM vault_pairings"),
        sql!("SELECT count(*) FROM storage_objects"),
        sql!("SELECT count(*) FROM login_sessions"),
        sql!("SELECT (SELECT count(*) FROM login_codes) + (SELECT count(*) FROM push_tokens)"),
        sql!("SELECT count(*) FROM vault_read_keys"),
        sql!("SELECT count(*) FROM download_days"),
    ]) {
        *count = query.scalar(db).await.unwrap();
    }
    counts
}

/// The vaults, files, codes and the rest of an account of `subject`:
/// its token and first vault.
async fn full_life(
    db: &Db,
    app: &Router,
    iss: &str,
    signs_in: &auth::Dino,
    seq: i64,
    subject: &str,
) -> (String, String) {
    let paid = change(iss, seq, subject, sync(json!(1_000_000), Value::Null));
    assert_eq!(push(app, &paid).await, 204);
    let token = sign_in(db, signs_in, subject).await;
    let sync_id = format!("{seq:032x}");
    let (status, body) = call(app, "/v1/vaults", &token, Some(payload(&sync_id))).await;
    assert_eq!(status, 201);
    let vault = serde_json::from_slice::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    for n in 0..3 {
        let key = format!("objects/{n:02x}/{}", "ab".repeat(31));
        let stored = transfer::store(app, &vault, &token, &key, vec![n; 40]).await;
        assert_eq!(stored, 201);
    }
    assert_eq!(register(app, &vault, &token, 1).await.0, 200);
    let head = json!({"expectedVersion":"0","operationId":Uuid::from_u128(seq as u128),
        "keyEpoch":1,"head":STANDARD.encode(b"sealed head")});
    let url = format!("/v1/vaults/{vault}/heads/{:032x}", 1);
    assert_eq!(json_put(app, &url, &token, &head).await.0, 200);
    let (status, _) = call(
        app,
        "/v1/session/codes",
        &token,
        Some(json!({"vault":vault})),
    )
    .await;
    assert_eq!(status, 200);
    read_keys::make(app, &vault, &token, "AI").await;
    let vault_id: Uuid = vault.parse().unwrap();
    let mut tx = db.begin().await.unwrap();
    let device: Uuid =
        sql!("SELECT d.id FROM devices d JOIN accounts a ON a.id=d.account_id WHERE a.subject=$1")
            .bind(subject)
            .scalar(&mut tx)
            .await
            .unwrap();
    sql!("INSERT INTO push_tokens(device_id,service,token,environment) VALUES ($1,'apns',$2,'sandbox')")
        .bind(device)
        .bind(subject.as_bytes())
        .execute(&mut tx)
        .await
        .unwrap();
    sql!("INSERT INTO vault_pairings(vault_id,id,device_id,hello,answered_by) VALUES ($1,$2,$3,$4,$3)")
        .bind(vault_id)
        .bind(sync_id)
        .bind(device)
        .bind(b"hello".as_slice())
        .execute(&mut tx)
        .await
        .unwrap();
    sql!("INSERT INTO vault_removed_devices(vault_id,sync_device_id,record) VALUES ($1,$2,$3)")
        .bind(vault_id)
        .bind([9u8; 16].as_slice())
        .bind(b"mark".as_slice())
        .execute(&mut tx)
        .await
        .unwrap();
    let account: Uuid = sql!("SELECT account_id FROM devices WHERE id=$1")
        .bind(device)
        .scalar(&mut tx)
        .await
        .unwrap();
    for (owner, reader) in [(account, "devices"), (vault_id, "keys")] {
        sql!("INSERT INTO download_days(owner,reader,day,bytes) VALUES ($1,$2,1,1)")
            .bind(owner)
            .bind(reader)
            .execute(&mut tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    (token, vault)
}

/// An account deleted in Dino ID: everything of it goes, nothing of
/// another's; its files in the background, a restart in the middle or a
/// storage that fails; and the person may come back, to nothing of it.
async fn deleted(
    db: &Db,
    server: &App,
    app: &Router,
    iss: &str,
    feed: &Feed,
    signs_in: &auth::Dino,
) {
    use crate::{billing::Outcome, deletion::clear};
    let storage::Storage::Disk(_) = &server.storage else {
        unreachable!()
    };
    let time = |ms: i64| {
        chrono::DateTime::from_timestamp_millis(ms)
            .unwrap()
            .to_rfc3339()
    };
    let gone = |seq: i64, sub: &str, at: i64| {
        let mut change = change(iss, seq, sub, json!([]));
        change["productAccountDeletedAt"] = json!(time(at));
        change
    };
    let at = now_ms();
    let listed = async || -> i64 {
        sql!("SELECT count(*) FROM removed_uploads")
            .scalar(db)
            .await
            .unwrap()
    };
    let due = async || {
        sql!("UPDATE removed_uploads SET remove_after=now()")
            .execute(db)
            .await
            .unwrap();
    };
    let (other, others_vault) = full_life(db, app, iss, signs_in, 100, "stays").await;
    let mut before = rows_in_all(db).await;
    let (token, vault) = full_life(db, app, iss, signs_in, 101, "leaves").await;
    let account: Uuid = sql!("SELECT id FROM accounts WHERE subject='leaves'")
        .scalar(db)
        .await
        .unwrap();
    // An upload under way, its URL in a device's hands.
    let key = format!("packs/{}", "cd".repeat(16));
    let wanted = json!({"objects":[{"key":key,"size":"5"}]});
    let (_, reply) = transfer::post(app, &transfer::prepare_path(&vault), &token, wanted).await;
    let pending = reply["objects"][0].clone();
    // It wrote in the other account's vault, as its member (nothing makes
    // one yet): the vault keeps its head, bound to no one.
    let theirs: Uuid = others_vault.parse().unwrap();
    sql!("INSERT INTO vault_members(vault_id,account_id,role) VALUES ($1,$2,'editor')")
        .bind(theirs)
        .bind(account)
        .execute(db)
        .await
        .unwrap();
    sql!(
        "INSERT INTO vault_heads(vault_id,sync_device_id,account_id,device_id,encrypted_head,version)
        SELECT $1,$2,account_id,id,$2,1 FROM devices WHERE account_id=$3"
    )
    .bind(theirs)
    .bind([7u8; 16].as_slice())
    .bind(account)
    .execute(db)
    .await
    .unwrap();
    before[5] += 1;
    // Its read keys, to its own vault and to that one.
    let (_, own) = read_keys::make(app, &vault, &token, "own").await;
    let (_, guest) = read_keys::make(app, &others_vault, &token, "guest").await;
    let by_key = async || {
        let state = |vault: &str| format!("/v1/vaults/{vault}/state");
        [
            call(app, &state(&vault), &own, None).await.0,
            call(app, &state(&others_vault), &guest, None).await.0,
        ]
    };
    assert_eq!(by_key().await, [200, 200]);
    let uploads: Vec<Uuid> = sql!("SELECT upload_id FROM storage_objects WHERE vault_id=$1")
        .bind(vault.parse::<Uuid>().unwrap())
        .scalars(db)
        .await
        .unwrap();
    assert_eq!(uploads.len(), 4);
    let landed = async || {
        let mut n = 0;
        for id in &uploads {
            n += server.storage.landed(*id).await.unwrap().is_some() as usize;
        }
        n
    };
    assert_eq!(landed().await, 3);

    // Not without Dino ID's signature.
    let body = gone(102, "leaves", at).to_string();
    assert_eq!(hook(app, &body, None).await, 401);
    let forged = sign("another-secret-0123456789abcdefghijklmnop", &body, now());
    assert_eq!(hook(app, &body, Some(forged)).await, 401);
    assert_eq!(call(app, "/v1/vaults", &token, None).await.0, 200);

    // An open event stream ends with it.
    let mut lease = server.auth.lease(db, &headers_of(&token)).await.unwrap();
    assert_eq!(push(app, &gone(102, "leaves", at)).await, 204);
    tokio::time::timeout(Duration::from_secs(5), lease.ended())
        .await
        .unwrap();
    assert_eq!(lease.check(db).await, Err(StatusCode::UNAUTHORIZED));
    assert_eq!(call(app, "/v1/vaults", &token, None).await.0, 401);
    assert_eq!(by_key().await, [401, 401]);
    assert_eq!(rows_of(db, account).await, 0);
    assert_eq!(rows_in_all(db).await, before, "nothing of anyone else");
    assert_eq!(call(app, "/v1/vaults", &other, None).await.0, 200);
    let first = format!("objects/00/{}", "ab".repeat(31));
    assert_eq!(
        transfer::fetch(app, &others_vault, &other, &first).await,
        (200, vec![0; 40])
    );

    // Its files: listed, and not touched while an upload could still land.
    assert_eq!(listed().await, 4);
    assert_eq!(clear(server).await.unwrap(), 0);
    assert_eq!(landed().await, 3);
    let (sent, _) = transfer::send_to(
        app,
        "PUT",
        pending["url"].as_str().unwrap(),
        &pending["headers"],
        b"later".to_vec(),
    )
    .await;
    assert_eq!(sent, 201, "a URL works until it runs out");
    due().await;
    // A storage that refuses: a folder where a file was. It stays listed,
    // and the rest goes.
    let storage::Storage::Disk(disk) = &server.storage else {
        unreachable!()
    };
    let stuck = disk.path(uploads[0]);
    std::fs::remove_file(&stuck).unwrap();
    std::fs::create_dir(&stuck).unwrap();
    assert_eq!(clear(server).await.unwrap(), 3);
    assert_eq!((landed().await, listed().await), (1, 1));
    assert_eq!(clear(server).await.unwrap(), 0, "not again at once");
    std::fs::remove_dir(&stuck).unwrap();
    // The server started again goes on from the list.
    let restarted = App {
        storage: server.storage.clone(),
        ..server.clone()
    };
    due().await;
    assert_eq!(clear(&restarted).await.unwrap(), 1);
    assert_eq!((landed().await, listed().await), (0, 0));

    // Repeated, or late from before: nothing is done.
    assert_eq!(push(app, &gone(102, "leaves", at)).await, 204);
    let late = change(iss, 101, "leaves", sync(json!(5000), Value::Null));
    assert_eq!(push(app, &late).await, 204);
    assert_eq!(kept(db, "leaves").await, Some(102));
    // A Dino ID token from before is refused, by the time Dino ID issued
    // it, whatever this server's clock says; it never makes an account.
    let signs = async |issued: i64| {
        auth::signed_in(db, signs_in, &token_of("leaves", issued), None)
            .await
            .map(drop)
    };
    for issued in [at - 600_000, at - 1000, at] {
        assert_eq!(signs(issued).await, Err(StatusCode::FORBIDDEN));
    }
    let untimed = crate::oidc::Verified {
        subject: "leaves".into(),
        issued: None,
    };
    let refused = auth::signed_in(db, signs_in, &untimed, None).await;
    assert_eq!(refused.err(), Some(StatusCode::FORBIDDEN));
    assert_eq!(rows_in_all(db).await, before);
    // One never seen here: known as deleted all the same.
    assert_eq!(push(app, &gone(105, "never-seen", at)).await, 204);
    let early = token_of("never-seen", at - 1000);
    let refused = auth::signed_in(db, signs_in, &early, None).await;
    assert_eq!(refused.err(), Some(StatusCode::FORBIDDEN));

    // The same person again: a new account, with nothing of the old one.
    let start = |seq: i64, sub: &str, deleted: i64| {
        let mut change = change(iss, seq, sub, sync(json!(200_000), Value::Null));
        change["productAccountDeletedAt"] = json!(time(deleted));
        change
    };
    feed.answer("leaves", StatusCode::OK, start(106, "leaves", at));
    let back = sign_in(db, signs_in, "leaves").await;
    let again: Uuid = sql!("SELECT id FROM accounts WHERE subject='leaves'")
        .scalar(db)
        .await
        .unwrap();
    assert_ne!(again, account);
    assert_eq!(
        storage_of(db, iss, "leaves").await,
        Some((Some(200_000), None))
    );
    assert_eq!(storage(app, &back).await["usedBytes"], "0");
    let (_, listed_vaults) = call(app, "/v1/vaults", &back, None).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&listed_vaults).unwrap()["vaults"],
        json!([])
    );
    // Neither its old session nor the new one reaches the old vault, and
    // an upload begun there is not taken into anything.
    let state = format!("/v1/vaults/{vault}/state");
    let old_key = format!("objects/09/{}", "ab".repeat(31));
    for (as_whom, reads, stores) in [(&token, 401, 401), (&back, 404, 404)] {
        assert_eq!(call(app, &state, as_whom, None).await.0, reads);
        let stored = transfer::store(app, &vault, as_whom, &old_key, vec![1; 40]).await;
        assert_eq!(stored, stores);
    }
    // Later changes apply to it as to any; the deletion told again, by a
    // repeat or by them, does nothing to it.
    let (status, _) = call(app, "/v1/vaults", &back, Some(payload(&"0e".repeat(16)))).await;
    assert_eq!(status, 201);
    assert_eq!(push(app, &gone(102, "leaves", at)).await, 204);
    assert_eq!(push(app, &start(107, "leaves", at)).await, 204);
    assert_eq!(kept(db, "leaves").await, Some(107));
    assert_eq!(rows_of(db, again).await, 5);
    // Deleted a second time.
    let second = now_ms() + 1000;
    assert_eq!(push(app, &gone(108, "leaves", second)).await, 204);
    assert_eq!(rows_of(db, again).await, 0);
    assert_eq!(call(app, "/v1/vaults", &back, None).await.0, 401);

    // Back before the word of the deletion came (a hook lost): the answer
    // to the question at the sign-in brings it, and the old account goes
    // before the new one is made.
    let (hers, _) = full_life(db, app, iss, signs_in, 120, "quick").await;
    let old: Uuid = sql!("SELECT id FROM accounts WHERE subject='quick'")
        .scalar(db)
        .await
        .unwrap();
    feed.answer("quick", StatusCode::OK, start(122, "quick", at));
    let anew = sign_in(db, signs_in, "quick").await;
    assert_eq!(rows_of(db, old).await, 0);
    assert_eq!(call(app, "/v1/vaults", &hers, None).await.0, 401);
    assert_eq!(call(app, "/v1/vaults", &anew, None).await.0, 200);
    assert_eq!(push(app, &gone(121, "quick", at)).await, 204);
    assert_eq!(call(app, "/v1/vaults", &anew, None).await.0, 200);
    due().await;
    clear(server).await.unwrap();

    // Read by a server from before deletions as a change without
    // entitlements: the feed says it again, at the same seq.
    assert_eq!(push(app, &change(iss, 130, "stays", json!([]))).await, 204);
    assert_eq!(call(app, "/v1/vaults", &other, None).await.0, 200);
    feed.changes.lock().unwrap().push(gone(130, "stays", at));
    let billing = server.auth.billing().unwrap();
    let pulled = billing.pull(db).await.unwrap();
    assert_eq!((pulled.deleted, pulled.applied), (1, 0));
    assert_eq!(call(app, "/v1/vaults", &other, None).await.0, 401);
    assert_eq!(listed().await, 3);
    assert_eq!(
        Outcome::Deleted.to_string(),
        "applied: the account was deleted"
    );
    // A time that cannot be read: refused, nothing done.
    let mut unread = gone(131, "early", at);
    unread["productAccountDeletedAt"] = json!("yesterday");
    assert_eq!(push(app, &unread).await, 400);
}

fn headers_of(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    headers
}

fn now_ms() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.unwrap().as_millis() as i64
}
