mod auth;
mod billing;
mod db;
mod devices;
mod events;
mod heads;
mod migrate;
mod objects;
mod oidc;
mod pairings;
mod push;
mod storage;
mod usage;
mod vaults;

use axum::{
    Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post, put},
};
use db::{Db, sql};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::{env, path::Path, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use uuid::Uuid;

// The server never accepts account IDs or device IDs as identity claims in a request.
#[derive(Clone)]
struct App {
    events: events::Hub,
    /// Wakes sleeping apps when a vault changes; `None`: no push key.
    push: Option<push::Push>,
    db: Db,
    storage: storage::Storage,
    /// How long the URLs for objects' bytes stay valid.
    transfer: objects::Transfer,
    auth: Arc<auth::Auth>,
}

type Result<T> = std::result::Result<T, StatusCode>;
fn unavailable(_: sqlx::Error) -> StatusCode {
    StatusCode::SERVICE_UNAVAILABLE
}

impl App {
    async fn device(&self, headers: &HeaderMap) -> Result<Uuid> {
        Ok(self.auth.lease(&self.db, headers).await?.device)
    }
}

fn connect_options(dir: &Path) -> PgConnectOptions {
    PgConnectOptions::new_without_pgpass()
        .socket(dir)
        .port(5432)
        .database("atomd_sync_test")
        .username("atomd_test")
        .ssl_mode(PgSslMode::Disable)
        .application_name("atomd-local-test")
}

enum Database {
    /// Tests: a disposable cluster on a Unix socket, checked to be one.
    Test(std::path::PathBuf),
    /// `ATOMD_DATABASE_URL` `postgres://…`: a database of the server's own.
    Postgres(Box<PgConnectOptions>),
    /// `ATOMD_DATABASE_URL` `sqlite://…`: a file of the server's own.
    Sqlite(String),
}

impl Database {
    fn from_env() -> std::result::Result<Option<Self>, Box<dyn std::error::Error>> {
        let test = env::var_os("ATOMD_TEST_SOCKET");
        let url = env::var("ATOMD_DATABASE_URL").ok();
        match (test, url) {
            (Some(_), Some(_)) => {
                Err("set ATOMD_TEST_SOCKET or ATOMD_DATABASE_URL, not both".into())
            }
            (Some(dir), None) => {
                let dir = std::path::PathBuf::from(dir);
                if !dir.is_absolute() {
                    return Err("absolute test socket directory required".into());
                }
                Ok(Some(Self::Test(dir)))
            }
            (None, Some(url)) if url.starts_with("sqlite:") => Ok(Some(Self::Sqlite(url))),
            (None, Some(url)) => {
                let options: PgConnectOptions = url
                    .parse()
                    .map_err(|_| "ATOMD_DATABASE_URL is not a postgres:// or sqlite:// URL")?;
                Ok(Some(Self::Postgres(Box::new(
                    options.application_name("atomd-sync-server"),
                ))))
            }
            (None, None) => Ok(None),
        }
    }

    async fn connect(&self) -> std::result::Result<Db, Box<dyn std::error::Error>> {
        let (options, max) = match self {
            Self::Test(dir) => (connect_options(dir), 3),
            Self::Postgres(options) => ((**options).clone(), 10),
            Self::Sqlite(url) => return Ok(Db::Lite(db::open_sqlite(url).await?)),
        };
        let db = PgPoolOptions::new()
            .max_connections(max)
            .acquire_timeout(Duration::from_secs(3))
            .connect_with(options)
            .await?;
        if let Self::Test(_) = self {
            let isolated: bool = sqlx::query_scalar(
                "SELECT current_database()='atomd_sync_test' AND inet_server_addr() IS NULL
                 AND current_setting('listen_addresses')='' AND current_user='atomd_test'",
            )
            .fetch_one(&db)
            .await?;
            if !isolated {
                return Err("unexpected database".into());
            }
        }
        Ok(Db::Pg(db))
    }

    /// Where the vaults' encrypted files go: the S3 bucket `ATOMD_S3_*`
    /// names, else the folder `ATOMD_DATA` (tests: one in the socket's).
    async fn storage(&self) -> std::result::Result<storage::Storage, Box<dyn std::error::Error>> {
        let var = |name: &str| env::var(name).ok().filter(|v| !v.trim().is_empty());
        if let Some(endpoint) = var("ATOMD_S3_ENDPOINT") {
            let path_style = match var("ATOMD_S3_PATH_STYLE").as_deref() {
                None | Some("false" | "0") => false,
                Some("true" | "1") => true,
                Some(_) => return Err("ATOMD_S3_PATH_STYLE: true or false".into()),
            };
            let no_overwrite = match var("ATOMD_S3_NO_OVERWRITE").as_deref() {
                None => None,
                Some("if-none-match") => Some(storage::NoOverwrite::IfNoneMatch),
                Some("oss") => Some(storage::NoOverwrite::Oss),
                Some("off") => Some(storage::NoOverwrite::Off),
                Some(_) => return Err("ATOMD_S3_NO_OVERWRITE: if-none-match, oss or off".into()),
            };
            let cfg = storage::S3Config {
                endpoint,
                public_endpoint: var("ATOMD_S3_PUBLIC_ENDPOINT").unwrap_or_default(),
                bucket: var("ATOMD_S3_BUCKET").ok_or("set ATOMD_S3_BUCKET")?,
                region: var("ATOMD_S3_REGION").unwrap_or_default(),
                prefix: var("ATOMD_S3_PREFIX").unwrap_or_default(),
                access_key: var("ATOMD_S3_ACCESS_KEY").unwrap_or_default(),
                secret_key: var("ATOMD_S3_SECRET_KEY").unwrap_or_default(),
                path_style,
                no_overwrite,
            };
            return Ok(storage::Storage::s3(cfg).await?);
        }
        let root = match self {
            Self::Test(dir) => dir.join("atomd-test-objects"),
            Self::Postgres(_) | Self::Sqlite(_) => {
                let root = std::path::PathBuf::from(env::var_os("ATOMD_DATA").unwrap_or_default());
                if !root.is_absolute() {
                    return Err(
                        "set ATOMD_DATA to an absolute folder for the vaults' files, \
                                or ATOMD_S3_* for a bucket"
                            .into(),
                    );
                }
                root
            }
        };
        std::fs::create_dir_all(&root)?;
        Ok(storage::Storage::disk(root))
    }
}

async fn ready(State(app): State<App>) -> Result<StatusCode> {
    let ok: bool = sql!(
        pg: "SELECT EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('vault_heads')
                     AND attname='key_epoch' AND NOT attisdropped)
         AND NOT EXISTS (
            SELECT FROM unnest(ARRAY['accounts','devices','vaults','vault_members',
                'vault_records','vault_heads','storage_accounts','storage_objects',
                'vault_removed_devices','vault_pairings','login_codes']) t
            WHERE to_regclass(t) IS NULL)",
        sqlite: "SELECT EXISTS (SELECT 1 FROM pragma_table_info('vault_heads') WHERE name='key_epoch')
         AND (SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('accounts',
            'devices','vaults','vault_members','vault_records','vault_heads','storage_accounts',
            'storage_objects','vault_removed_devices','vault_pairings','login_codes')) = 11",
    )
    .scalar(&app.db)
    .await
    .map_err(unavailable)?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::SERVICE_UNAVAILABLE)
    }
}

// Resolve the authenticated installation without exposing issuer/subject or
// requiring a storage entitlement. This endpoint never provisions an account.
async fn session(
    State(app): State<App>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> Result<axum::Json<serde_json::Value>> {
    if uri.query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let device = app.device(&headers).await?;
    let mut conn = app.db.acquire().await.map_err(unavailable)?;
    let account = vaults::account(&mut conn, device).await?;
    Ok(axum::Json(
        serde_json::json!({"accountId": account, "deviceId": device}),
    ))
}

/// What a client asks before signing in: this is an atomd sync server, of
/// this version, and how a device signs in to it.
async fn info(State(app): State<App>) -> axum::Json<serde_json::Value> {
    let sign_in = match app.auth.method() {
        auth::Method::Code => "code",
        auth::Method::Dino => "dino",
        auth::Method::Test => "test",
    };
    axum::Json(serde_json::json!({
        "service": "atomd-sync",
        "version": env!("CARGO_PKG_VERSION"),
        "signIn": sign_in,
        "push": if app.push.is_some() { vec!["apns"] } else { vec![] },
    }))
}

fn router(app: App) -> Router {
    let mut routes = Router::new()
        .route("/readyz", get(ready))
        .route("/v1/info", get(info))
        .route("/v1/session", get(session).delete(auth::logout))
        .route("/v1/session/exchange", post(auth::exchange))
        .route("/v1/session/codes", post(auth::login_code))
        .route(
            "/v1/session/codes/{id}",
            get(auth::code_state).delete(auth::drop_code),
        )
        .route("/v1/session/refresh", post(auth::refresh))
        .route("/v1/devices", get(devices::list))
        .route("/v1/devices/{id}", delete(devices::revoke))
        .route("/v1/push", put(push::register).delete(push::unregister))
        .route("/v1/storage", get(usage::get))
        .route("/v1/events", get(events::subscribe))
        .route("/v1/vaults", get(vaults::list).post(vaults::create))
        .route(
            "/v1/vaults/{id}/records/{key}",
            get(vaults::record).put(vaults::put_record),
        )
        .route("/v1/vaults/{id}/pairings", get(pairings::waiting))
        .route(
            "/v1/vaults/{id}/pairings/{pairing}",
            put(pairings::open).delete(pairings::close),
        )
        .route(
            "/v1/vaults/{id}/pairings/{pairing}/answer",
            get(pairings::answer_of).put(pairings::answer),
        )
        .route(
            "/v1/vaults/{id}/pairings/{pairing}/done",
            get(pairings::finish_of).put(pairings::finish),
        )
        .route("/v1/vaults/{id}/state", get(heads::state))
        .route(
            "/v1/vaults/{id}/moved",
            put(heads::put_moved).delete(heads::drop_moved),
        )
        .route("/v1/vaults/{id}/devices/{device}", put(heads::register))
        .route(
            "/v1/vaults/{id}/devices/{device}/removed",
            put(heads::remove),
        )
        .route("/v1/vaults/{id}/heads/{device}", put(heads::publish))
        .route("/v1/vaults/{id}/entries", get(objects::entries))
        .layer(DefaultBodyLimit::max(32768));
    // Only with billing on; no session: the signature is the proof.
    if app.auth.billing().is_some() {
        routes = routes.merge(
            Router::new()
                .route("/v1/billing/hook", post(billing::hook))
                .layer(DefaultBodyLimit::max(billing::HOOK_BODY)),
        );
    }
    routes
        // A batch of up to 512 objects: the routes above keep their own limit.
        .route("/v1/vaults/{id}/objects/prepare", post(objects::prepare))
        .route("/v1/vaults/{id}/objects/complete", post(objects::complete))
        .route("/v1/vaults/{id}/objects/download", post(objects::download))
        .layer(DefaultBodyLimit::max(objects::BATCH_BODY))
        // No session: the token is the grant (disk storage only).
        .route(
            "/v1/blobs/{token}",
            get(objects::blob_get).put(objects::blob_put),
        )
        .layer(axum::middleware::map_response(
            |mut response: axum::response::Response| async move {
                response.headers_mut().insert(
                    "cache-control",
                    axum::http::HeaderValue::from_static("no-store"),
                );
                response
            },
        ))
        .with_state(app)
}

const HELP: &str = "atomd-sync-server: the sync service for atomd vaults

USAGE
    atomd-sync-server            serve (brings the database schema up to date first)
    atomd-sync-server migrate    only bring the schema up to date
    atomd-sync-server invite [--days N]
                                 print a one-time code that makes a new account
                                 (sign-in by code; default: valid 7 days)

ENVIRONMENT
    ATOMD_DATABASE_URL   postgres://user:password@host:5432/database (a database of its own),
                         or sqlite:///absolute/path/sync.db (a file of its own, one server process)
    ATOMD_DATA           absolute folder for the vaults' encrypted files, or a bucket:
    ATOMD_S3_ENDPOINT    https://s3.<region>.amazonaws.com, an R2, MinIO or OSS address:
                         where this server reaches the bucket (OSS: may be the internal one)
      ATOMD_S3_PUBLIC_ENDPOINT (where devices reach it; default: ATOMD_S3_ENDPOINT),
      ATOMD_S3_BUCKET, ATOMD_S3_ACCESS_KEY, ATOMD_S3_SECRET_KEY,
      ATOMD_S3_REGION (default: from an AWS or OSS address, else us-east-1; R2: auto),
      ATOMD_S3_PREFIX (a folder in the bucket), ATOMD_S3_PATH_STYLE (true for
      endpoint/bucket addresses; always for an IP address or a one-word host),
      ATOMD_S3_NO_OVERWRITE (if-none-match, oss or off; default: oss on
      aliyuncs.com, else if-none-match)
    ATOMD_GRANT_SECONDS  how long a device's URL to upload or download a file works
                         (default 900)
    ATOMD_LISTEN         address to listen on (default 127.0.0.1:8787)
    ATOMD_QUOTA          bytes each new account may store (default: no limit)
    ATOMD_SIGN_IN        code (default) or dino
      dino: ATOMD_DINO_ISSUER, ATOMD_DINO_CLIENT, ATOMD_PUBLIC_URL, and without billing
        ATOMD_NEW_ACCOUNT_QUOTA (bytes each new account may store; default: none)
      billing (dino only; storage comes only from Dino ID entitlements; all four or none):
        ATOMD_DINO_PRODUCT (the product's ID in Dino ID), ATOMD_DINO_BILLING_HOOK_SECRET
        (the hook's secret; the hook is POST /v1/billing/hook), ATOMD_DINO_BILLING_CLIENT and
        ATOMD_DINO_BILLING_CLIENT_SECRET (a confidential client of the product, for the
        changes feed and to ask about new accounts); ATOMD_DINO_SYNC_ENTITLEMENT (default
        sync), ATOMD_BILLING_GRACE_DAYS (writable this long after the entitlement ends;
        default 7)
    ATOMD_APNS_KEY       the .p8 key that wakes the app on iPhones and iPads when a vault
                         changes (only its publisher has one); with ATOMD_APNS_KEY_ID,
                         ATOMD_APNS_TEAM_ID, ATOMD_APNS_TOPIC (the app's bundle ID)
";

fn bytes(var: &str) -> std::result::Result<Option<i64>, Box<dyn std::error::Error>> {
    match env::var(var).ok().filter(|v| !v.trim().is_empty()) {
        Some(v) => Ok(Some(
            v.trim()
                .parse::<i64>()
                .ok()
                .filter(|q| *q >= 0)
                .ok_or(format!("{var}: a number of bytes"))?,
        )),
        None => Ok(None),
    }
}

/// `ATOMD_GRANT_SECONDS`: 1 to 3600, default 900.
fn transfer_from_env() -> std::result::Result<objects::Transfer, Box<dyn std::error::Error>> {
    match env::var("ATOMD_GRANT_SECONDS")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        None => Ok(objects::Transfer::DEFAULT),
        Some(v) => {
            let seconds = v
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|s| (1..=3600).contains(s))
                .ok_or("ATOMD_GRANT_SECONDS: 1 to 3600")?;
            Ok(objects::Transfer {
                grant: Duration::from_secs(seconds),
            })
        }
    }
}

/// How devices sign in: a local test adapter, Dino ID, or one-time codes.
fn auth_from_env() -> std::result::Result<auth::Auth, Box<dyn std::error::Error>> {
    let tokens = env::var("ATOMD_TEST_TOKENS").ok();
    let grants = env::var("ATOMD_TEST_GRANTS").ok();
    if tokens.is_some() || grants.is_some() {
        billing::from_env(None)?;
        return Ok(auth::Auth::configured(tokens, grants, None)?);
    }
    match env::var("ATOMD_SIGN_IN").as_deref() {
        Ok("dino") => {
            let issuer = env::var("ATOMD_DINO_ISSUER").map_err(|_| "set ATOMD_DINO_ISSUER")?;
            // With billing, storage comes only from Dino ID.
            let quota = match billing::from_env(Some(&issuer))? {
                Some(_)
                    if env::var("ATOMD_NEW_ACCOUNT_QUOTA").is_ok_and(|v| !v.trim().is_empty()) =>
                {
                    return Err(
                        "ATOMD_NEW_ACCOUNT_QUOTA: with billing on, storage comes only \
                        from Dino ID entitlements; unset it"
                            .into(),
                    );
                }
                Some(billing) => auth::Quota::Billing(Arc::new(billing)),
                None => auth::Quota::Fixed(bytes("ATOMD_NEW_ACCOUNT_QUOTA")?),
            };
            // This service's own resource URI is the access token's audience.
            let audience =
                env::var("ATOMD_PUBLIC_URL").unwrap_or_else(|_| "http://127.0.0.1:8787".into());
            let client = env::var("ATOMD_DINO_CLIENT").unwrap_or_else(|_| "atomd-app".into());
            Ok(auth::Auth::dino(auth::Dino {
                issuer: oidc::Issuer::new(issuer, audience, client)?,
                quota,
            }))
        }
        Ok("code") | Err(_) => {
            billing::from_env(None)?;
            Ok(auth::Auth::codes(auth::Codes {
                quota: bytes("ATOMD_QUOTA")?,
            }))
        }
        Ok(other) => Err(format!("ATOMD_SIGN_IN: code or dino, not {other}").into()),
    }
}

async fn shutdown() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("a SIGTERM handler");
        tokio::select! {
            _ = interrupt => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    let _ = interrupt.await;
}

/// An HTTP client that never follows a redirect, its TLS on `ring` (as
/// the database's) and the system's certificates.
pub(crate) fn http_client() -> reqwest::ClientBuilder {
    // Already installed by an earlier call: fine. `ring`, as the database
    // connection's, rather than a second TLS library built from C.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let command = args.first().map(String::as_str);
    match command {
        Some("-h" | "--help" | "help") => {
            print!("{HELP}");
            return Ok(());
        }
        Some("-V" | "--version") => {
            println!("atomd-sync-server {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        None | Some("serve" | "migrate" | "invite") => {}
        Some(other) => return Err(format!("unknown command {other}; see --help").into()),
    }
    let database = Database::from_env()?;
    if let Some(command @ ("migrate" | "invite")) = command {
        let database = database.ok_or("set ATOMD_DATABASE_URL")?;
        let db = database.connect().await?;
        let applied = migrate::run(&db).await?;
        if command == "migrate" {
            println!("schema up to date ({applied} migrations applied)");
            return Ok(());
        }
        let days: i64 = match args.get(1..).unwrap_or_default() {
            [] => 7,
            [flag, n] if flag == "--days" => n
                .parse()
                .ok()
                .filter(|d| (1..=90).contains(d))
                .ok_or("--days: 1 to 90")?,
            _ => return Err("usage: atomd-sync-server invite [--days N]".into()),
        };
        let code = auth::new_code(&db, None, None, days * 24 * 60).await?;
        println!("{code}");
        eprintln!("A one-time code for a new account, valid {days} days.");
        return Ok(());
    }
    let mut routes = Router::new().route("/healthz", get(async || "ok\n"));
    if let Some(database) = database {
        let auth = auth_from_env()?;
        let transfer = transfer_from_env()?;
        let db = database.connect().await?;
        let applied = migrate::run(&db).await?;
        if applied > 0 {
            eprintln!("Database schema brought up to date ({applied} migrations).");
        }
        auth.register(&db).await?;
        auth.listen(&db);
        if auth.method() == auth::Method::Code
            && let Some(code) = auth::first_code(&db).await?
        {
            eprintln!(
                "No account yet. In atomd, Settings › Sync › Your own server, sign in with\n\n    {code}\n\n\
                 It makes the first account and works once, for 7 days. More: atomd-sync-server invite"
            );
        }
        let storage = database.storage().await?;
        let push = push::Apns::from_env()?
            .map(|apns| push::Push::start(db.clone(), push::Gateway::Apns(Box::new(apns))));
        if push.is_some() {
            eprintln!("Waking apps through Apple's push service.");
        }
        if let Some(billing) = auth.billing() {
            eprintln!(
                "Storage follows the Dino ID entitlements of {}: changes come to \
                 POST /v1/billing/hook, the feed is read every 10 minutes, and new \
                 accounts are asked about.",
                billing.product()
            );
            billing::reconcile(billing.clone(), db.clone());
        }
        let app = App {
            events: events::Hub::default(),
            push,
            storage,
            transfer,
            db,
            auth: Arc::new(auth),
        };
        // Reservations that ran out go back; what their uploads left goes.
        let sweeper = app.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(transfer.sweep_every());
            loop {
                every.tick().await;
                objects::sweep(&sweeper).await;
            }
        });
        routes = routes.merge(router(app));
    } else {
        routes = routes.route("/readyz", get(async || StatusCode::SERVICE_UNAVAILABLE));
    }
    let listen = env::var("ATOMD_LISTEN").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let listener = TcpListener::bind(&listen).await?;
    eprintln!("Listening on {}", listener.local_addr()?);
    axum::serve(listener, routes)
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests;
