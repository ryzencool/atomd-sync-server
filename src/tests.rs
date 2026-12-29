use super::*;
use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

fn payload(id: &str) -> Value {
    let wrapped = format!("01{}", "ab".repeat(72));
    let key = json!({"version":1,"vault":id,"salt":"ab".repeat(16),"passphrase":wrapped,"recovery":wrapped,
        "kdf":{"m_kib":65536,"t":3,"p":1}});
    json!({"syncVaultId":id,"encryptedName":STANDARD.encode(b"sealed name"),"wrappedKeyFile":STANDARD.encode(key.to_string())})
}

async fn call(app: &Router, path: &str, token: &str, data: Option<Value>) -> (u16, Vec<u8>) {
    let req = Request::builder()
        .method(if data.is_some() { "POST" } else { "GET" })
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(data.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    (
        response.status().as_u16(),
        to_bytes(response.into_body(), 65536)
            .await
            .unwrap()
            .to_vec(),
    )
}

#[tokio::test]
async fn reject_unknown_token_without_db() {
    let app = router(App {
        events: events::Hub::default(),
        push: None,
        db: Db::Pg(
            PgPoolOptions::new().connect_lazy_with(connect_options(Path::new("/nonexistent"))),
        ),
        auth: Arc::new(auth::Auth::fixed(vec![])),
        storage: storage::Storage::disk(Path::new("/nonexistent").into()),
        transfer: objects::Transfer::DEFAULT,
    });
    assert_eq!(call(&app, "/v1/vaults", "invalid", None).await.0, 401);
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL on ATOMD_TEST_SOCKET"]
async fn isolated_vaults() {
    let dir = env::var("ATOMD_TEST_SOCKET").unwrap();
    assert!(Path::new(&dir).is_absolute());
    let options = connect_options(Path::new(&dir));
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .unwrap();
    assert!(sqlx::query_scalar::<_,bool>("SELECT inet_server_addr() IS NULL AND current_database()='atomd_sync_test' AND current_setting('listen_addresses')='' AND current_user='atomd_test'").fetch_one(&admin).await.unwrap());
    let nonce: Uuid = sqlx::query_scalar("SELECT gen_random_uuid()")
        .fetch_one(&admin)
        .await
        .unwrap();
    let schema = format!("test_{}", nonce.simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&admin)
        .await
        .unwrap();
    let db = PgPoolOptions::new()
        .max_connections(3)
        .connect_with(options.options([("search_path", schema.as_str())]))
        .await
        .unwrap();
    assert_eq!(migrate::run(&Db::Pg(db.clone())).await.unwrap(), 15);
    assert_eq!(
        migrate::run(&Db::Pg(db.clone())).await.unwrap(),
        0,
        "applied once"
    );
    sqlx::raw_sql(include_str!("../tests/schema.sql"))
        .execute(&db)
        .await
        .unwrap();
    let mut tokens = vec![];
    for name in ["alice", "bob"] {
        let device:Uuid=sqlx::query_scalar("WITH a AS (INSERT INTO accounts(issuer,subject) VALUES('test',$1) RETURNING id),
            s AS (INSERT INTO storage_accounts(account_id,quota_bytes,max_vaults) SELECT id,1024,1 FROM a)
            INSERT INTO devices(account_id) SELECT id FROM a RETURNING id").bind(name).fetch_one(&db).await.unwrap();
        tokens.push((name.to_string(), device));
    }
    let root = Path::new(&dir).join(&schema);
    std::fs::create_dir(&root).unwrap();
    let alice = tokens[0].1;
    check_exchange(&db, &root, alice, tokens[1].1).await;
    check_device_revocation(&db, &root, alice).await;
    let phone: Uuid = sqlx::query_scalar(
        "INSERT INTO devices(account_id) SELECT account_id FROM devices WHERE id=$1 RETURNING id",
    )
    .bind(alice)
    .fetch_one(&db)
    .await
    .unwrap();
    let guest: Uuid = sqlx::query_scalar(
        "WITH a AS (INSERT INTO accounts(issuer,subject) VALUES('test','guest') RETURNING id)
        INSERT INTO devices(account_id) SELECT id FROM a RETURNING id",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    tokens.push(("guest".into(), guest));
    tokens.push(("phone".into(), phone));
    let events = events::Hub::default();
    let app = router(App {
        events: events.clone(),
        push: None,
        db: Db::Pg(db.clone()),
        storage: storage::Storage::disk(root.clone()),
        transfer: objects::Transfer::DEFAULT,
        auth: Arc::new(auth::Auth::fixed(tokens)),
    });
    assert_eq!(call(&app, "/readyz", "", None).await.0, 204);
    assert_eq!(
        call(&app, "/v1/storage?accountId=bob", "alice", None)
            .await
            .0,
        400
    );
    assert_eq!(call(&app, "/v1/storage", "bad", None).await.0, 401);
    let session = "/v1/session";
    assert_eq!(call(&app, session, "invalid", None).await.0, 401);
    assert_eq!(
        call(&app, "/v1/session?accountId=bob", "alice", None)
            .await
            .0,
        400
    );
    let (status, body) = call(&app, "/v1/storage", "guest", None).await;
    assert_eq!(status, 200);
    let guest_reply: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(guest_reply.get("storage"), Some(&Value::Null));
    let mut identities = vec![];
    for token in ["alice", "phone", "bob"] {
        let (code, body) = call(&app, session, token, None).await;
        assert_eq!(code, 200);
        let identity: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(identity.as_object().unwrap().len(), 2);
        identities.push(identity);
    }
    assert_eq!(identities[0]["deviceId"], json!(alice));
    assert_eq!(identities[1]["deviceId"], json!(phone));
    assert_eq!(identities[0]["accountId"], identities[1]["accountId"]);
    assert_ne!(identities[0]["accountId"], identities[2]["accountId"]);
    let installations = "/v1/devices";
    assert_eq!(call(&app, installations, "bad", None).await.0, 401);
    assert_eq!(
        call(&app, "/v1/devices?accountId=bob", "alice", None)
            .await
            .0,
        400
    );
    for (i, token) in ["alice", "phone", "bob", "guest"].iter().enumerate() {
        let (code, body) = call(&app, installations, token, None).await;
        assert_eq!(code, 200);
        let reply: Value = serde_json::from_slice(&body).unwrap();
        let devices = reply["devices"].as_array().unwrap();
        assert_eq!(devices.len(), if i < 2 { 2 } else { 1 });
        assert_eq!(devices[0]["current"], true);
        assert_eq!(devices[0].as_object().unwrap().len(), 4);
        assert!(
            devices[0]["createdAtMs"]
                .as_str()
                .unwrap()
                .parse::<i64>()
                .is_ok()
        );
        if i < 3 {
            assert_eq!(reply["accountId"], identities[i]["accountId"]);
            assert_eq!(devices[0]["deviceId"], identities[i]["deviceId"]);
        } else {
            assert_eq!(devices[0]["deviceId"], json!(guest));
        }
        if i < 2 {
            assert_eq!(devices[1]["deviceId"], identities[1 - i]["deviceId"]);
            assert_eq!(devices[1]["current"], false);
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/events", listener.local_addr().unwrap());
    let http = app.clone();
    let task = tokio::spawn(async move { axum::serve(listener, http).await.unwrap() });
    rejected(&url, "bad", 401).await;
    rejected(&format!("{url}?token=test"), "alice", 400).await;
    let mut mobile = subscribe(&url, "phone").await;
    let mut owner = subscribe(&url, "alice").await;
    let mut outsider = subscribe(&url, "bob").await;
    let path = "/v1/vaults";
    let one = payload(&"01".repeat(16));
    let two = payload(&"02".repeat(16));
    let mut invalid = one.clone();
    invalid["wrappedKeyFile"] = two["wrappedKeyFile"].clone();
    assert_eq!(call(&app, path, "alice", Some(invalid)).await.0, 400);
    let (a, b) = tokio::join!(
        call(&app, path, "alice", Some(one.clone())),
        call(&app, path, "alice", Some(two.clone()))
    );
    let (success, limit, winner) = if a.0 == 201 { (a, b, one) } else { (b, a, two) };
    assert_eq!((success.0, limit.0), (201, 507));
    assert_eq!(call(&app, path, "alice", Some(winner.clone())).await.0, 409);
    let vault: Value = serde_json::from_slice(&success.1).unwrap();
    let id = vault["id"].as_str().unwrap();
    let list: Value = serde_json::from_slice(&call(&app, path, "alice", None).await.1).unwrap();
    assert_eq!(list["vaults"][0]["id"], id);
    assert_eq!(list["vaults"][0]["role"], "owner");
    assert_eq!(call(&app, path, "bob", None).await.1, br#"{"vaults":[]}"#);
    let record = format!(
        "{path}/{id}/records/{}",
        URL_SAFE_NO_PAD.encode("keys/vault.key")
    );
    assert_eq!(call(&app, &record, "bob", None).await.0, 404);
    assert_eq!(
        call(&app, &record, "alice", None).await.1,
        STANDARD
            .decode(winner["wrappedKeyFile"].as_str().unwrap())
            .unwrap()
    );
    check_heads(&app, id).await;
    for socket in [&mut owner, &mut mobile] {
        let mut seen = Vec::new();
        for _ in 1..=6 {
            let msg = next_event(socket).await;
            let rev = msg["revision"].as_str().unwrap().parse::<u64>().unwrap();
            assert_eq!(
                msg,
                json!({"type":"vault.changed","vaultId":id,"revision":rev.to_string()})
            );
            seen.push(rev);
        }
        seen.sort();
        assert_eq!(seen, vec![1, 2, 3, 4, 5, 6]);
        quiet(socket).await;
    }
    quiet(&mut outsider).await;
    check_head_permissions(&app, &db, id, &mut outsider).await;
    let bob: Uuid = sqlx::query_scalar("SELECT id FROM accounts WHERE subject='bob'")
        .fetch_one(&db)
        .await
        .unwrap();
    events.notify(bob, id.parse().unwrap(), 99); // stale recipient after revocation
    quiet(&mut outsider).await;
    for socket in [&mut owner, &mut mobile] {
        assert_eq!(next_event(socket).await["revision"], "7");
    }
    check_removed(&app, id, "alice", "phone", "bob").await;
    for socket in [&mut owner, &mut mobile] {
        assert_eq!(next_event(socket).await["revision"], "8");
        quiet(socket).await;
    }
    check_objects(&app, &db, id, &root, alice).await;
    let after = storage(&app, "alice").await;
    assert_eq!(after, storage(&app, "phone").await);
    assert_eq!(after["expired"], true);
    assert!(after["writableUntilMs"].is_string());
    assert_eq!(after["reservedBytes"], "0");
    assert_ne!(after["usedBytes"], "0");
    assert_eq!(storage(&app, "bob").await["usedBytes"], "0");
    assert!(audit(&db).await.is_empty());
    // Inject drift only inside a rollback-only test transaction.
    let mut tx = db.begin().await.unwrap();
    sqlx::query("UPDATE storage_accounts SET used_bytes=used_bytes+1 WHERE account_id=(SELECT account_id FROM devices WHERE id=$1)")
        .bind(alice).execute(&mut *tx).await.unwrap();
    let reports = sqlx::query_as::<_, Drift>(REPORT)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].1, reports[0].2 + 1);
    tx.rollback().await.unwrap();
    sqlx::query("UPDATE devices SET revoked_at=now() WHERE id=$1")
        .bind(alice)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(call(&app, "/v1/storage", "alice", None).await.0, 401);
    assert_eq!(call(&app, installations, "alice", None).await.0, 401);
    assert_eq!(revoke_device(&app, "alice", phone).await, 401);
    let remaining: Value =
        serde_json::from_slice(&call(&app, installations, "phone", None).await.1).unwrap();
    assert_eq!(remaining["devices"].as_array().unwrap().len(), 1);
    assert_eq!(remaining["devices"][0]["deviceId"], json!(phone));
    assert_eq!(call(&app, session, "alice", None).await.0, 401);
    assert_eq!(call(&app, session, "phone", None).await.0, 200);
    assert_eq!(call(&app, &record, "alice", None).await.0, 401);
    assert_eq!(state(&app, id, "alice", "*").await.0, 401);
    assert_eq!(register(&app, id, "phone", 2).await.0, 403);
    assert_eq!(state(&app, id, "phone", "").await.0, 200);
    rejected(&url, "alice", 401).await;
    let user: Uuid = sqlx::query_scalar("SELECT account_id FROM devices WHERE id=$1")
        .bind(alice)
        .fetch_one(&db)
        .await
        .unwrap();
    events.notify(user, id.parse().unwrap(), 100);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), owner.next())
            .await
            .unwrap(),
        Some(Ok(Message::Close(_)))
    ));
    assert_eq!(next_event(&mut mobile).await["revision"], "100");
    sqlx::query("UPDATE accounts SET disabled_at=now() WHERE id=$1")
        .bind(user)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(call(&app, "/v1/storage", "phone", None).await.0, 401);
    assert_eq!(call(&app, installations, "phone", None).await.0, 401);
    assert_eq!(revoke_device(&app, "phone", alice).await, 401);
    assert_eq!(call(&app, session, "phone", None).await.0, 401);
    assert_eq!(call(&app, session, "bob", None).await.0, 200);
    drop((mobile, owner, outsider));
    task.abort();
    billing::scenario(Db::Pg(db.clone()), &root).await;
    read_keys::scenario(Db::Pg(db.clone()), &root).await;
    limits::scenario(Db::Pg(db.clone()), &root).await;
    // Back to the schema of 0.6.1 (CHANGELOG.md), and up again: the data stays.
    let vaults = || sqlx::query_scalar::<_, i64>("SELECT count(*) FROM vaults").fetch_one(&db);
    let before = vaults().await.unwrap();
    sqlx::raw_sql(
        "DROP TABLE vault_read_keys, download_days;
        DELETE FROM schema_migrations WHERE version IN (14, 15);",
    )
    .execute(&db)
    .await
    .unwrap();
    assert_eq!(migrate::run(&Db::Pg(db.clone())).await.unwrap(), 2);
    assert_eq!(vaults().await.unwrap(), before);
    db.close().await;
    std::fs::remove_dir_all(root).unwrap();
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
}

#[tokio::test]
async fn local_batch_limits() {
    let app = router(App {
        events: events::Hub::default(),
        push: None,
        db: Db::Pg(
            PgPoolOptions::new().connect_lazy_with(connect_options(Path::new("/nonexistent"))),
        ),
        storage: storage::Storage::disk("/nonexistent".into()),
        transfer: objects::Transfer::DEFAULT,
        auth: Arc::new(auth::Auth::fixed(vec![("test".into(), Uuid::nil())])),
    });
    transfer::malformed(&app, &Uuid::nil().to_string(), "test").await;
}

async fn check_objects(app: &Router, db: &PgPool, id: &str, root: &Path, alice: Uuid) {
    use transfer::{fetch, store};
    let key = format!("objects/ab/{}", "1".repeat(62));
    let usage = || {
        sqlx::query_scalar::<_, i64>("SELECT sum(used_bytes)::bigint FROM storage_accounts")
            .fetch_one(db)
    };
    assert_eq!(store(app, id, "bob", &key, vec![1]).await, 404);
    // The folder gone after the reservation: the bytes can't land, so
    // the upload can't complete.
    let moved = root.with_extension("offline");
    std::fs::rename(root, &moved).unwrap();
    assert_eq!(store(app, id, "alice", &key, vec![1]).await, 503);
    std::fs::rename(moved, root).unwrap();
    assert_eq!(fetch(app, id, "alice", &key).await.0, 404);
    assert_eq!(usage().await.unwrap(), 0);
    // Under way with another size: refused until it runs out.
    sqlx::query("UPDATE storage_objects SET reservation_expires_at=now()-interval '1 second' WHERE status='pending'")
        .execute(db)
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        store(app, id, "alice", &key, vec![0xff; 300]),
        store(app, id, "alice", &key, vec![0xff; 300])
    );
    assert!(
        matches!((a, b), (201, 201) | (201, 204) | (204, 201)),
        "{a} {b}"
    );
    assert_eq!(store(app, id, "alice", &key, vec![0; 300]).await, 204);
    assert_eq!(store(app, id, "alice", &key, vec![0; 299]).await, 409);
    assert_eq!(fetch(app, id, "bob", &key).await.0, 404);
    assert_eq!(fetch(app, id, "alice", &key).await, (200, vec![0xff; 300]));
    assert_eq!(usage().await.unwrap(), 300);
    let pack = format!("packs/{}", "e".repeat(32));
    let index = format!("{pack}.idx");
    let (a, b) = tokio::join!(
        store(app, id, "alice", &pack, vec![3; 500]),
        store(app, id, "alice", &index, vec![4; 500])
    );
    assert!(matches!((a, b), (201, 507) | (507, 201)));
    assert_eq!(usage().await.unwrap(), 800);
    let list = format!("/v1/vaults/{id}/entries?prefix=objects/ab/");
    assert_eq!(call(app, &list, "bob", None).await.0, 404);
    let entries: Value = serde_json::from_slice(&call(app, &list, "alice", None).await.1).unwrap();
    assert_eq!(entries["entries"][0]["key"], key);
    assert_eq!(entries["entries"][0]["size"], "300");
    assert_eq!(std::fs::read_dir(root).unwrap().count(), 2);

    let many: Vec<Value> = (0..100)
        .map(|n| json!({"key": format!("objects/ab/{n:062x}"), "size": "1"}))
        .collect();
    let (status, reply) = transfer::post(
        app,
        &transfer::prepare_path(id),
        "alice",
        json!({ "objects": many }),
    )
    .await;
    assert_eq!(status, 200);
    let mut done = Vec::new();
    for item in reply["objects"].as_array().unwrap() {
        let url = item["url"].as_str().unwrap();
        let sent = transfer::send_to(app, "PUT", url, &item["headers"], vec![1]).await;
        assert_eq!(sent.0, 201);
        done.push(json!({"key": item["key"], "uploadId": item["uploadId"]}));
    }
    let (status, reply) = transfer::post(
        app,
        &transfer::complete_path(id),
        "alice",
        json!({ "uploads": done }),
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        reply["uploads"]
            .as_array()
            .unwrap()
            .iter()
            .all(|u| u["result"] == "ready")
    );
    let first: Value = serde_json::from_slice(&call(app, &list, "alice", None).await.1).unwrap();
    assert_eq!(first["entries"].as_array().unwrap().len(), 100);
    let cursor = first["nextCursor"].as_str().unwrap();
    let second = format!("{list}&cursor={cursor}");
    let page: Value = serde_json::from_slice(&call(app, &second, "alice", None).await.1).unwrap();
    assert_eq!(entries, page);
    assert_eq!(
        call(app, &second.replace("objects/ab/", "packs/"), "alice", None)
            .await
            .0,
        400
    );
    sqlx::query("UPDATE storage_accounts SET quota_bytes=100000")
        .execute(db)
        .await
        .unwrap();
    let big = format!("packs/{}", "a".repeat(32));
    assert_eq!(store(app, id, "alice", &big, vec![9; 65536]).await, 201);
    assert_eq!(fetch(app, id, "alice", &big).await.1, vec![9; 65536]);
    sqlx::query("UPDATE storage_accounts SET quota_bytes=used_bytes+1024")
        .execute(db)
        .await
        .unwrap();
    check_s3(db, id, alice).await;
    sqlx::query("UPDATE storage_accounts SET writable_until=now()-interval '1 day'")
        .execute(db)
        .await
        .unwrap();
    assert_eq!(store(app, id, "alice", &big, vec![9; 65536]).await, 403);
    assert_eq!(fetch(app, id, "alice", &big).await.0, 200);
}

async fn json_put(app: &Router, url: &str, token: &str, payload: &Value) -> (u16, Value) {
    let req = Request::put(url)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let body = to_bytes(res.into_body(), 65536).await.unwrap();
    (
        status,
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        },
    )
}

async fn register(app: &Router, id: &str, token: &str, n: u32) -> (u16, Value) {
    json_put(
        app,
        &format!("/v1/vaults/{id}/devices/{n:032x}"),
        token,
        &json!({"record":STANDARD.encode(token)}),
    )
    .await
}

async fn state(app: &Router, id: &str, token: &str, etag: &str) -> (u16, String, Value) {
    let req = Request::get(format!("/v1/vaults/{id}/state"))
        .header("authorization", format!("Bearer {token}"))
        .header("if-none-match", etag)
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let tag = res
        .headers()
        .get("etag")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let body = to_bytes(res.into_body(), 65536).await.unwrap();
    (
        status,
        tag,
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        },
    )
}

async fn check_heads(app: &Router, id: &str) {
    let url = format!("/v1/vaults/{id}/heads/{:032x}", 1);
    let other = format!("/v1/vaults/{id}/heads/{:032x}", 2);
    let post = |op: u128, v: u32| json!({"expectedVersion":v.to_string(),"keyEpoch":1,"operationId":Uuid::from_u128(op),"head":STANDARD.encode(op.to_be_bytes())});
    let a = post(1, 0);
    let b = post(2, 0);
    assert_eq!(json_put(app, &url, "alice", &a).await.0, 409);
    assert_eq!(register(app, id, "bob", 1).await.0, 404);
    for _ in 0..2 {
        assert_eq!(
            register(app, id, "alice", 1).await,
            (200, json!({"version":"0","revision":"2"}))
        );
    }
    assert_eq!(register(app, id, "phone", 1).await.0, 409);
    assert_eq!(json_put(app, &url, "phone", &a).await.0, 409);
    let (code, tag, s) = state(app, id, "phone", "").await;
    assert_eq!(code, 200);
    assert!(!tag.is_empty());
    assert_eq!(s["heads"], json!([]));
    assert_eq!(s["devices"].as_array().unwrap().len(), 1);
    assert_eq!(state(app, id, "bob", &tag).await.0, 404);
    assert_eq!(
        state(app, id, "alice", &tag).await,
        (304, tag.clone(), Value::Null)
    );
    let (r1, r2) = tokio::join!(
        json_put(app, &url, "alice", &a),
        json_put(app, &url, "alice", &b)
    );
    let (won, lost, winner) = if r1.0 == 200 {
        (r1, r2, &a)
    } else {
        (r2, r1, &b)
    };
    assert_eq!(won, (200, json!({"version":"1","revision":"3"})));
    assert_eq!(lost.0, 409);
    assert_eq!(json_put(app, &url, "alice", winner).await, won);
    let mut changed = winner.clone();
    changed["head"] = json!("AQ==");
    assert_eq!(json_put(app, &url, "alice", &changed).await.0, 409);
    let (code, new_tag, s) = state(app, id, "phone", &tag).await;
    assert_eq!(code, 200);
    assert_ne!(new_tag, tag);
    assert_eq!(s["heads"][0]["head"], winner["head"]);
    let mut wrong_epoch = post(3, 1);
    wrong_epoch["keyEpoch"] = json!(2);
    assert_eq!(json_put(app, &url, "alice", &wrong_epoch).await.0, 409);
    assert_eq!(register(app, id, "phone", 2).await.1["revision"], "4");
    let next = post(3, 1);
    let first = post(4, 0);
    let (left, right) = tokio::join!(
        json_put(app, &url, "alice", &next),
        json_put(app, &other, "phone", &first)
    );
    assert_eq!((left.0, right.0), (200, 200));
    assert_ne!(left.1["revision"], right.1["revision"]);
    assert_eq!(json_put(app, &url, "alice", winner).await.0, 409);
    assert_eq!(
        json_put(app, &url, "alice", &next).await.1,
        json!({"version":"2","revision":"6"})
    );
    let s = state(app, id, "alice", "").await.2;
    assert_eq!(s["revision"], "6");
    assert_eq!(s["heads"].as_array().unwrap().len(), 2);
    assert_eq!(s["heads"][0]["head"], next["head"]);
    assert_eq!(s["heads"][1]["head"], first["head"]);
}

async fn check_head_permissions(app: &Router, db: &PgPool, id: &str, viewer: &mut Socket) {
    let vault = Uuid::parse_str(id).unwrap();
    // Imported heads without an installation binding must remain read-only.
    sqlx::query(
        "INSERT INTO vault_heads(vault_id,sync_device_id,encrypted_head,version)
        VALUES($1,uuid_send($2),'imported',1)",
    )
    .bind(vault)
    .bind(Uuid::from_u128(3))
    .execute(db)
    .await
    .unwrap();
    assert_eq!(register(app, id, "alice", 3).await.0, 409);
    sqlx::query(
        "INSERT INTO vault_members(vault_id,account_id,role)
        SELECT $1,id,'viewer' FROM accounts WHERE subject='bob'",
    )
    .bind(vault)
    .execute(db)
    .await
    .unwrap();
    let (status, tag, _) = state(app, id, "bob", "").await;
    assert_eq!(status, 200);
    assert_eq!(register(app, id, "bob", 4).await.0, 403);
    assert_eq!(register(app, id, "phone", 5).await.0, 200);
    assert_eq!(next_event(viewer).await["revision"], "7");
    sqlx::query("UPDATE vault_members SET revoked_at=now() WHERE vault_id=$1 AND role='viewer'")
        .bind(vault)
        .execute(db)
        .await
        .unwrap();
    assert_eq!(state(app, id, "bob", &tag).await.0, 404);
}

/// Removing a device of the vault: any member writes the mark, the first
/// one stands, and every device reads it with the heads. One new revision.
async fn check_removed(app: &Router, id: &str, one: &str, other: &str, outsider: &str) {
    let mark = |device: &str| format!("/v1/vaults/{id}/devices/{device}/removed");
    let put = async |url: &str, token: &str, body: Vec<u8>| {
        let (status, reply) = sqlite::send(app, "PUT", url, token, body).await;
        (
            status,
            serde_json::from_slice(&reply).unwrap_or(Value::Null),
        )
    };
    let before = state(app, id, one, "").await.2;
    assert_eq!(before["removed"], json!([]));
    // A device that never wrote here: a moved vault brings such marks.
    let device = format!("{:032x}", 0xab);
    let url = mark(&device);
    let first = put(&url, one, b"first".to_vec()).await;
    assert_eq!(first.0, 200);
    // Again, by anyone: what is there stands, and nobody is woken.
    assert_eq!(put(&url, one, b"first".to_vec()).await, first);
    assert_eq!(put(&url, other, b"second".to_vec()).await, first);

    let after = state(app, id, other, "").await.2;
    assert_eq!(after["revision"], first.1["revision"]);
    assert_eq!(
        after["removed"],
        json!([{"syncDeviceId":device,"record":STANDARD.encode(b"first")}])
    );
    // Nothing else of the vault changed.
    assert_eq!(after["heads"], before["heads"]);
    assert_eq!(after["devices"], before["devices"]);

    for body in [Vec::new(), vec![1; 16385]] {
        assert_eq!(put(&mark(&"cd".repeat(16)), one, body).await.0, 400);
    }
    for bad in ["abc", &"AB".repeat(16)] {
        assert_eq!(put(&mark(bad), one, vec![1]).await.0, 400);
    }
    assert_eq!(put(&url, "nobody", vec![1]).await.0, 401);
    assert_eq!(put(&url, outsider, vec![1]).await.0, 404);
}

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Error, Message, client::IntoClientRequest},
};
type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
async fn connect(url: &str, token: &str) -> std::result::Result<Socket, Error> {
    let mut req = url.into_client_request().unwrap();
    req.headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    connect_async(req).await.map(|(socket, _)| socket)
}
async fn rejected(url: &str, token: &str, code: u16) {
    assert!(
        matches!(connect(url,token).await,Err(Error::Http(res)) if res.status().as_u16()==code)
    );
}
async fn subscribe(url: &str, token: &str) -> Socket {
    let mut ws = connect(url, token).await.unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap(),
        Some(Ok(Message::Ping(_)))
    ));
    ws.flush().await.unwrap();
    ws
}
async fn next_event(ws: &mut Socket) -> Value {
    let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    serde_json::from_str(msg.to_text().unwrap()).unwrap()
}
async fn quiet(ws: &mut Socket) {
    assert!(
        tokio::time::timeout(Duration::from_millis(80), ws.next())
            .await
            .is_err()
    );
}

async fn session_router(db: &PgPool, root: &Path, grants: &Value) -> Router {
    let auth = auth::Auth::configured(None, Some(grants.to_string()), None).unwrap();
    let db = Db::Pg(db.clone());
    auth.register(&db).await.unwrap();
    auth.listen(&db);
    router(App {
        db,
        storage: storage::Storage::disk(root.to_owned()),
        transfer: objects::Transfer::DEFAULT,
        events: events::Hub::default(),
        push: None,
        auth: Arc::new(auth),
    })
}

fn token_hash(token: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes()).to_vec()
}

async fn check_exchange(db: &PgPool, root: &Path, alice: Uuid, bob: Uuid) {
    let code = "a".repeat(64);
    let wrong_user = "b".repeat(64);
    let wrong_issuer = "c".repeat(64);
    let second = "d".repeat(64);
    let extra = "e".repeat(64);
    let expired = "f".repeat(64);
    let grants = json!([
        [code, "test", "alice", alice],
        [wrong_user, "test", "alice", bob],
        [wrong_issuer, "other", "alice", alice],
        [second, "test", "alice", alice],
        [extra, "test", "alice", alice],
        [expired, "test", "alice", alice]
    ]);
    let app = session_router(db, root, &grants).await;
    let peer = session_router(db, root, &grants).await;
    let session = "/v1/session";
    let exchange = "/v1/session/exchange";
    assert_eq!(call(&app, session, &code, None).await.0, 401);
    for denied in [&wrong_user, &wrong_issuer] {
        assert_eq!(call(&app, exchange, denied, Some(json!({}))).await.0, 401);
    }
    let (a, b) = tokio::join!(
        call(&app, exchange, &code, Some(json!({}))),
        call(&peer, exchange, &code, Some(json!({})))
    );
    let (ok, bad) = if a.0 == 200 { (a, b) } else { (b, a) };
    assert_eq!((ok.0, bad.0), (200, 401));
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT consumed_at IS NOT NULL FROM preview_grants WHERE code_hash=$1"
        )
        .bind(token_hash(&code))
        .fetch_one(db)
        .await
        .unwrap()
    );
    assert_eq!(
        sqlx::query(
            "UPDATE preview_grants SET expires_at=now()-interval '1 second' WHERE code_hash=$1"
        )
        .bind(token_hash(&expired))
        .execute(db)
        .await
        .unwrap()
        .rows_affected(),
        1
    );
    // Reloading identical configuration must neither reset consumption nor renew expired codes.
    let restarted = session_router(db, root, &grants).await;
    for denied in [&code, &expired] {
        assert_eq!(
            call(&restarted, exchange, denied, Some(json!({}))).await.0,
            401
        );
    }
    let response: Value = serde_json::from_slice(&ok.1).unwrap();
    let token = response["accessToken"].as_str().unwrap();
    assert!(token != code && token.len() == 64);
    let identity: Value =
        serde_json::from_slice(&call(&app, session, token, None).await.1).unwrap();
    assert_eq!(identity["deviceId"], json!(alice));
    let other: Value =
        serde_json::from_slice(&call(&app, exchange, &second, Some(json!({}))).await.1).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/events", listener.local_addr().unwrap());
    let http = restarted.clone();
    let task = tokio::spawn(async move { axum::serve(listener, http).await.unwrap() });
    let mut socket = subscribe(&url, token).await;
    let refresh = "/v1/session/refresh";
    let old = response["refreshToken"].as_str().unwrap();
    assert_ne!(old, token);
    assert_eq!(call(&app, session, old, None).await.0, 401);
    assert_eq!(call(&app, refresh, token, Some(json!({}))).await.0, 401);
    assert_eq!(
        call(
            &app,
            "/v1/session/refresh?accountId=bob",
            old,
            Some(json!({}))
        )
        .await
        .0,
        400
    );
    // The answer lost, or asked twice: again with the same token, and only
    // what the last one gave is good.
    let (a, b) = tokio::join!(
        call(&app, refresh, old, Some(json!({}))),
        call(&peer, refresh, old, Some(json!({})))
    );
    assert_eq!((a.0, b.0), (200, 200));
    let ok = call(&app, refresh, old, Some(json!({}))).await;
    assert_eq!(ok.0, 200);
    let rotated: Value = serde_json::from_slice(&ok.1).unwrap();
    assert_ne!(rotated["refreshToken"], old);
    assert_ne!(rotated["accessToken"], token);
    for lost in [&a.1, &b.1] {
        let lost: Value = serde_json::from_slice(lost).unwrap();
        for (path, token, body) in [
            (session, &lost["accessToken"], None),
            (refresh, &lost["refreshToken"], Some(json!({}))),
        ] {
            assert_eq!(call(&app, path, token.as_str().unwrap(), body).await.0, 401);
        }
    }
    // Once the new ones are used, the old one is spent.
    let used = rotated["accessToken"].as_str().unwrap();
    assert_eq!(call(&app, "/v1/devices", used, None).await.0, 200);
    assert_eq!(call(&app, refresh, old, Some(json!({}))).await.0, 401);
    assert_eq!(call(&app, session, token, None).await.0, 401);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), socket.next())
            .await
            .unwrap(),
        Some(Ok(Message::Close(_)))
    ));
    rejected(&url, token, 401).await;
    assert_eq!(call(&restarted, session, token, None).await.0, 401);
    assert_eq!(call(&restarted, refresh, old, Some(json!({}))).await.0, 401);
    let token = rotated["accessToken"].as_str().unwrap();
    let next: Value = serde_json::from_slice(&call(&app, session, token, None).await.1).unwrap();
    assert_eq!(next, identity);
    let mut socket = subscribe(&url, token).await;
    let req = Request::delete(session)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        peer.clone().oneshot(req).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), socket.next())
            .await
            .unwrap(),
        Some(Ok(Message::Close(_)))
    ));
    assert_eq!(call(&app, session, token, None).await.0, 401);
    assert_eq!(
        call(
            &app,
            refresh,
            rotated["refreshToken"].as_str().unwrap(),
            Some(json!({}))
        )
        .await
        .0,
        401
    );
    assert_eq!(
        call(&app, session, other["accessToken"].as_str().unwrap(), None)
            .await
            .0,
        200
    );
    task.abort();
    check_session_deadline(db, &app, &peer, alice, &other, &extra).await;
}

async fn check_session_deadline(
    db: &PgPool,
    app: &Router,
    peer: &Router,
    device: Uuid,
    first: &Value,
    extra: &str,
) {
    let access = first["accessToken"].as_str().unwrap();
    let refresh = first["refreshToken"].as_str().unwrap();
    let deadline: String = sqlx::query_scalar(
        "UPDATE login_sessions SET access_until=now()-interval '1 second', refresh_until=now()+interval '90 seconds'
         WHERE device_id=$1 AND access_hash=$2 AND refresh_hash=$3 RETURNING refresh_until::text")
        .bind(device).bind(token_hash(access)).bind(token_hash(refresh)).fetch_one(db).await.unwrap();
    assert_eq!(call(peer, "/v1/session", access, None).await.0, 401);
    // A separate login must not prune a renewable session.
    assert_eq!(
        call(app, "/v1/session/exchange", extra, Some(json!({})))
            .await
            .0,
        200
    );
    let path = "/v1/session/refresh";
    let (status, body) = call(peer, path, refresh, Some(json!({}))).await;
    assert_eq!(status, 200);
    let next: Value = serde_json::from_slice(&body).unwrap();
    assert!((1..=90).contains(&next["expiresIn"].as_u64().unwrap()));
    let access = next["accessToken"].as_str().unwrap();
    let refresh = next["refreshToken"].as_str().unwrap();
    assert_eq!(call(app, "/v1/session", access, None).await.0, 200);
    let renewed: String = sqlx::query_scalar(
        "SELECT refresh_until::text FROM login_sessions WHERE device_id=$1 AND access_hash=$2 AND refresh_hash=$3")
        .bind(device).bind(token_hash(access)).bind(token_hash(refresh)).fetch_one(db).await.unwrap();
    assert_eq!(renewed, deadline);
    assert_eq!(sqlx::query("UPDATE login_sessions SET access_until=now()-interval '2 seconds', refresh_until=now()-interval '1 second' WHERE refresh_hash=$1")
        .bind(token_hash(refresh)).execute(db).await.unwrap().rows_affected(), 1);
    assert_eq!(call(app, path, refresh, Some(json!({}))).await.0, 401);
}

// The same account's files in a bucket: the devices move the bytes
// straight to it, the server only signs, measures and removes. The
// budget stays exact throughout (the drift report finds nothing).
async fn check_s3(db: &PgPool, vault: &str, device: Uuid) {
    let (port, task, _) = transfer::s3_double(false).await;
    let bob: Uuid = sqlx::query_scalar(
        "SELECT d.id FROM devices d JOIN accounts a ON a.id=d.account_id WHERE a.subject='bob'",
    )
    .fetch_one(db)
    .await
    .unwrap();
    let state = App {
        events: events::Hub::default(),
        push: None,
        db: Db::Pg(db.clone()),
        storage: transfer::s3_storage(port),
        transfer: objects::Transfer::DEFAULT,
        auth: Arc::new(auth::Auth::fixed(vec![
            ("preview".into(), device),
            ("stranger".into(), bob),
        ])),
    };
    let app = router(state.clone());
    transfer::no_blobs_on_s3(&app).await;
    transfer::direct(&state, vault, "preview", "stranger", false).await;
    assert!(audit(db).await.is_empty());
    let key = format!("packs/{:032x}", 21);
    assert_eq!(
        transfer::store(&app, vault, "preview", &key, vec![0; 1021]).await,
        507
    );
    assert!(audit(db).await.is_empty());
    task.abort();
}

const REPORT: &str = include_str!("../reports/storage-drift.sql");
type Drift = (Uuid, i64, i64, i64, i64, i64);
async fn audit(db: &PgPool) -> Vec<Drift> {
    let mut tx = db.begin().await.unwrap();
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await
        .unwrap();
    let rows = sqlx::query_as(REPORT).fetch_all(&mut *tx).await.unwrap();
    tx.rollback().await.unwrap();
    rows
}
async fn storage(app: &Router, token: &str) -> Value {
    let (status, body) = call(app, "/v1/storage", token, None).await;
    assert_eq!(status, 200);
    let value: Value = serde_json::from_slice(&body).unwrap();
    value["storage"].clone()
}

async fn revoke_device(app: &Router, token: &str, target: Uuid) -> u16 {
    let req = Request::delete(format!("/v1/devices/{target}"))
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    app.clone().oneshot(req).await.unwrap().status().as_u16()
}

async fn check_device_revocation(db: &PgPool, root: &Path, outsider: Uuid) {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "WITH a AS (INSERT INTO accounts(issuer,subject) VALUES ('test','revoke') RETURNING id)
         INSERT INTO devices(account_id) SELECT id FROM a CROSS JOIN generate_series(1,3) RETURNING id"
    ).fetch_all(db).await.unwrap();
    let grants: Vec<_> = [0, 1, 1, 1, 2]
        .into_iter()
        .enumerate()
        .map(|(i, n)| json!([format!("{i:064x}"), "test", "revoke", ids[n]]))
        .collect();
    let grants = json!(grants);
    let app = session_router(db, root, &grants).await;
    let peer = session_router(db, root, &grants).await;
    let mut tokens = vec![];
    let mut refreshes = vec![];
    for i in [0, 1, 2, 4] {
        let (status, body) = call(
            &app,
            "/v1/session/exchange",
            &format!("{i:064x}"),
            Some(json!({})),
        )
        .await;
        assert_eq!(status, 200);
        let reply: Value = serde_json::from_slice(&body).unwrap();
        refreshes.push(reply["refreshToken"].as_str().unwrap().to_owned());
        tokens.push(reply["accessToken"].as_str().unwrap().to_owned());
    }
    let caller = &tokens[0];
    assert_eq!(revoke_device(&app, "bad", ids[1]).await, 401);
    assert_eq!(revoke_device(&app, caller, ids[0]).await, 409);
    assert_eq!(revoke_device(&app, caller, outsider).await, 404);
    assert_eq!(revoke_device(&app, caller, Uuid::nil()).await, 404);
    let query = Request::delete(format!("/v1/devices/{}?accountId={outsider}", ids[1]))
        .header("authorization", format!("Bearer {caller}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(query).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/events", listener.local_addr().unwrap());
    let http = app.clone();
    let task = tokio::spawn(async move { axum::serve(listener, http).await.unwrap() });
    let sockets = [
        subscribe(&url, &tokens[1]).await,
        subscribe(&url, &tokens[2]).await,
    ];
    for _ in 0..2 {
        assert_eq!(revoke_device(&peer, caller, ids[1]).await, 204);
    }
    for (mut socket, token) in sockets.into_iter().zip(&tokens[1..3]) {
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), socket.next())
                .await
                .unwrap(),
            Some(Ok(Message::Close(_)))
        ));
        assert_eq!(call(&app, "/v1/session", token, None).await.0, 401);
        rejected(&url, token, 401).await;
    }
    assert_eq!(
        call(
            &app,
            "/v1/session/exchange",
            &format!("{:064x}", 3),
            Some(json!({}))
        )
        .await
        .0,
        401
    );
    for token in &refreshes[1..3] {
        assert_eq!(
            call(&app, "/v1/session/refresh", token, Some(json!({})))
                .await
                .0,
            401
        );
    }
    assert_eq!(revoke_device(&app, &tokens[1], ids[0]).await, 401);
    // A fresh process cannot make a revoked installation valid by loading
    // the original fixed credentials again.
    let restarted = router(App {
        db: Db::Pg(db.clone()),
        storage: storage::Storage::disk(root.to_owned()),
        transfer: objects::Transfer::DEFAULT,
        events: events::Hub::default(),
        push: None,
        auth: Arc::new(auth::Auth::fixed(vec![("old".to_owned(), ids[1])])),
    });
    assert_eq!(call(&restarted, "/v1/session", "old", None).await.0, 401);
    assert_eq!(revoke_device(&restarted, "old", ids[0]).await, 401);
    let pair = tokio::join!(
        revoke_device(&app, caller, ids[2]),
        revoke_device(&peer, &tokens[3], ids[0])
    );
    assert!(matches!(pair, (204, 401) | (401, 204)), "{pair:?}");
    task.abort();
}

mod billing;
mod limits;
mod read_keys;
mod sqlite;
mod transfer;
