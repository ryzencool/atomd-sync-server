//! A server of one's own on SQLite: every route, signed in by code, on a
//! file in a temporary folder (no database server to run).
use super::*;

pub(super) async fn send(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: Vec<u8>,
) -> (u16, Vec<u8>) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status().as_u16();
    (
        status,
        to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec(),
    )
}

/// A folder of its own under the system's temporary one.
fn scratch() -> std::path::PathBuf {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).unwrap();
    env::temp_dir().join(format!("atomd-sqlite-{}", hex::encode(bytes)))
}

fn parse(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap()
}

/// Signs in with a code as shown (dashes and all): access and refresh tokens.
pub(super) async fn sign_in(app: &Router, code: &str) -> (String, String) {
    let (status, body) = call(
        app,
        "/v1/session/exchange",
        &code.replace('-', ""),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let tokens = parse(&body);
    (
        tokens["accessToken"].as_str().unwrap().to_owned(),
        tokens["refreshToken"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn sqlite_server() {
    let dir = scratch();
    let url = format!("sqlite://{}", dir.join("sync.db").display());
    let db = Db::Lite(db::open_sqlite(&url).await.unwrap());
    assert_eq!(migrate::run(&db).await.unwrap(), 10);
    assert_eq!(migrate::run(&db).await.unwrap(), 0, "applied once");
    let files = dir.join("files");
    std::fs::create_dir_all(&files).unwrap();
    let first = auth::first_code(&db).await.unwrap().unwrap();
    let server = App {
        events: events::Hub::default(),
        push: None,
        db: db.clone(),
        storage: storage::Storage::disk(files.clone()),
        transfer: objects::Transfer::DEFAULT,
        auth: Arc::new(auth::Auth::codes(auth::Codes {
            quota: Some(100_000),
        })),
    };
    let app = router(server.clone());
    assert_eq!(call(&app, "/readyz", "", None).await.0, 204);
    assert_eq!(
        parse(&call(&app, "/v1/info", "", None).await.1)["signIn"],
        "code"
    );

    // The first code makes the account, once; a device signed in makes
    // another's.
    let (laptop, laptop_refresh) = sign_in(&app, &first).await;
    let exchange = "/v1/session/exchange";
    let spent = call(&app, exchange, &first.replace('-', ""), Some(json!({}))).await;
    assert_eq!(spent.0, 401);
    assert!(auth::first_code(&db).await.unwrap().is_none());
    let (status, body) = call(&app, "/v1/session/codes", &laptop, Some(json!({}))).await;
    assert_eq!(status, 200);
    let made = parse(&body);
    let made_at = format!("/v1/session/codes/{}", made["id"].as_str().unwrap());
    let live = parse(&call(&app, &made_at, &laptop, None).await.1);
    assert_eq!(live["state"], "live");
    assert!((590..=600).contains(&live["expiresIn"].as_i64().unwrap()));
    let (phone, _) = sign_in(&app, made["code"].as_str().unwrap()).await;
    // The device that made it sees it was used; a used code stays so.
    assert_eq!(
        parse(&call(&app, &made_at, &laptop, None).await.1)["state"],
        "used"
    );
    assert_eq!(
        send(&app, "DELETE", &made_at, &laptop, Vec::new()).await.0,
        204
    );
    assert_eq!(
        parse(&call(&app, &made_at, &laptop, None).await.1)["state"],
        "used"
    );
    // Taken back before use: gone, and it signs nobody in.
    let again = parse(
        &call(&app, "/v1/session/codes", &laptop, Some(json!({})))
            .await
            .1,
    );
    let path = format!("/v1/session/codes/{}", again["id"].as_str().unwrap());
    assert_eq!(
        send(&app, "DELETE", &path, &laptop, Vec::new()).await.0,
        204
    );
    assert_eq!(call(&app, &path, &laptop, None).await.0, 404);
    let taken = call(
        &app,
        exchange,
        &again["code"].as_str().unwrap().replace('-', ""),
        Some(json!({})),
    )
    .await;
    assert_eq!(taken.0, 401);
    assert_eq!(
        call(&app, "/v1/session/codes/NOT-AN-ID", &laptop, None)
            .await
            .0,
        404
    );
    let me = parse(&call(&app, "/v1/session", &laptop, None).await.1);
    let other = parse(&call(&app, "/v1/session", &phone, None).await.1);
    assert_eq!(me["accountId"], other["accountId"]);
    assert_ne!(me["deviceId"], other["deviceId"]);
    let devices = parse(&call(&app, "/v1/devices", &laptop, None).await.1);
    assert_eq!(devices["devices"].as_array().unwrap().len(), 2);
    assert_eq!(devices["devices"][0]["current"], true);
    assert!(
        devices["devices"][0]["createdAtMs"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap()
            > 1.7e12 as i64
    );
    let usage = storage(&app, &laptop).await;
    assert_eq!(
        (usage["quotaBytes"].as_str(), usage["usedBytes"].as_str()),
        (Some("100000"), Some("0"))
    );
    assert_eq!(usage["expired"], false);

    // A vault, its key file, and heads.
    let one = payload(&"01".repeat(16));
    let (status, body) = call(&app, "/v1/vaults", &laptop, Some(one.clone())).await;
    assert_eq!(status, 201);
    let id = parse(&body)["id"].as_str().unwrap().to_owned();
    assert_eq!(call(&app, "/v1/vaults", &phone, Some(one)).await.0, 409);
    let list = parse(&call(&app, "/v1/vaults", &phone, None).await.1);
    assert_eq!(list["vaults"][0]["id"], id.as_str());
    assert_eq!(list["vaults"][0]["syncVaultId"], "01".repeat(16));
    assert_eq!(list["vaults"][0]["role"], "owner");
    // A code made to add a device to this vault names it to the device
    // that signed in with it; a vault not the account's makes none.
    let made = parse(
        &call(
            &app,
            "/v1/session/codes",
            &laptop,
            Some(json!({"vault": id})),
        )
        .await
        .1,
    );
    let at = format!("/v1/session/codes/{}", made["id"].as_str().unwrap());
    assert_eq!(
        parse(&call(&app, &at, &laptop, None).await.1)["vault"],
        id.as_str()
    );
    let (tablet, _) = sign_in(&app, made["code"].as_str().unwrap()).await;
    let seen = parse(&call(&app, &at, &tablet, None).await.1);
    assert_eq!(
        (seen["state"].as_str(), seen["vault"].as_str()),
        (Some("used"), Some(id.as_str()))
    );
    let tablet_id: Uuid = parse(&call(&app, "/v1/session", &tablet, None).await.1)["deviceId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(revoke_device(&app, &laptop, tablet_id).await, 204);
    let stranger = json!({"vault": "00000000-0000-4000-8000-000000000000"});
    assert_eq!(
        call(&app, "/v1/session/codes", &laptop, Some(stranger))
            .await
            .0,
        404
    );
    assert_eq!(
        call(&app, "/v1/session/codes", &laptop, Some(json!({"for": id})))
            .await
            .0,
        400
    );
    let record = format!(
        "/v1/vaults/{id}/records/{}",
        URL_SAFE_NO_PAD.encode("keys/vault.key")
    );
    let key =
        json!({"version":2,"vault":"01".repeat(16),"recovery":format!("01{}", "cd".repeat(72))});
    let key = key.to_string().into_bytes();
    assert_eq!(
        send(&app, "PUT", &record, &laptop, key.clone()).await.0,
        204
    );
    assert_eq!(call(&app, &record, &phone, None).await, (200, key));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws = format!("ws://{}/v1/events", listener.local_addr().unwrap());
    let http = app.clone();
    let task = tokio::spawn(async move { axum::serve(listener, http).await.unwrap() });
    let mut events = subscribe(&ws, &laptop).await;

    assert_eq!(
        register(&app, &id, &laptop, 1).await,
        (200, json!({"version":"0","revision":"2"}))
    );
    assert_eq!(next_event(&mut events).await["revision"], "2");
    // The vault devices each sign-in runs: the client names them.
    let devices = parse(&call(&app, "/v1/devices", &phone, None).await.1);
    let runs: Vec<_> = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["current"].as_bool().unwrap(), d["syncDevices"].clone()))
        .collect();
    assert_eq!(
        runs,
        [(true, json!([])), (false, json!([format!("{:032x}", 1)]))]
    );
    let head = format!("/v1/vaults/{id}/heads/{:032x}", 1);
    let publication = json!({"expectedVersion":"0","keyEpoch":1,"operationId":Uuid::from_u128(7),"head":STANDARD.encode(b"head")});
    let published = json!({"version":"1","revision":"3"});
    assert_eq!(
        json_put(&app, &head, &laptop, &publication).await,
        (200, published.clone())
    );
    assert_eq!(next_event(&mut events).await["revision"], "3");
    assert_eq!(
        json_put(&app, &head, &laptop, &publication).await,
        (200, published),
        "the same operation again"
    );
    assert_eq!(
        json_put(&app, &head, &phone, &publication).await.0,
        409,
        "another device's head"
    );
    let (status, tag, s) = state(&app, &id, &phone, "").await;
    assert_eq!(status, 200);
    assert_eq!(s["heads"][0]["head"], STANDARD.encode(b"head"));
    assert_eq!(s["heads"][0]["syncDeviceId"], format!("{:032x}", 1));
    assert_eq!(state(&app, &id, &phone, &tag).await.0, 304);

    // Files: admitted once, counted, listed, and a lost upload given back.
    use transfer::{fetch, store};
    let key = format!("objects/ab/{}", "1".repeat(62));
    let (a, b) = tokio::join!(
        store(&app, &id, &laptop, &key, vec![7; 300]),
        store(&app, &id, &phone, &key, vec![7; 300])
    );
    assert!(
        matches!((a, b), (201, 201) | (201, 204) | (204, 201)),
        "{a} {b}"
    );
    assert_eq!(store(&app, &id, &laptop, &key, vec![7; 299]).await, 409);
    assert_eq!(fetch(&app, &id, &phone, &key).await, (200, vec![7; 300]));
    let pack = format!("packs/{}", "e".repeat(32));
    assert_eq!(store(&app, &id, &laptop, &pack, vec![3; 500]).await, 201);
    assert_eq!(
        store(&app, &id, &laptop, &format!("{pack}.idx"), vec![4; 50]).await,
        201
    );
    let listing = parse(
        &call(
            &app,
            &format!("/v1/vaults/{id}/entries?prefix=packs/"),
            &phone,
            None,
        )
        .await
        .1,
    );
    let keys: Vec<_> = listing["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["key"].clone())
        .collect();
    assert_eq!(keys, [json!(pack), json!(format!("{pack}.idx"))]);
    assert!(
        listing["entries"][0]["modified"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap()
            > 1.7e12 as i64
    );
    assert_eq!(storage(&app, &laptop).await["usedBytes"], "850");
    // An upload cut off midway: its reservation runs out, the next write
    // gives the space back.
    let Db::Lite(pool) = &db else { unreachable!() };
    sqlx::query(
        "INSERT INTO storage_objects(vault_id,object_key,size_bytes,reservation_expires_at)
         VALUES ($1,$2,40,0)",
    )
    .bind(Uuid::parse_str(&id).unwrap())
    .bind(format!("packs/{}", "f".repeat(32)))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE storage_accounts SET reserved_bytes=40")
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(storage(&app, &laptop).await["reservedBytes"], "40");
    assert_eq!(
        store(
            &app,
            &id,
            &laptop,
            &format!("packs/{}", "a".repeat(32)),
            vec![1; 10]
        )
        .await,
        201
    );
    let usage = storage(&app, &laptop).await;
    assert_eq!(
        (usage["reservedBytes"].as_str(), usage["usedBytes"].as_str()),
        (Some("0"), Some("860"))
    );
    assert_eq!(
        store(
            &app,
            &id,
            &laptop,
            &format!("packs/{}", "b".repeat(32)),
            vec![1; 100_000]
        )
        .await,
        507
    );
    // A batch past the quota: what fits is reserved, the rest refused.
    let (status, reply) = transfer::post(
        &app,
        &transfer::prepare_path(&id),
        &laptop,
        json!({"objects":[
            {"key": format!("packs/{}", "b".repeat(32)), "size": "1000"},
            {"key": format!("packs/{}", "c".repeat(32)), "size": "99000"},
            {"key": key, "size": "300"},
        ]}),
    )
    .await;
    assert_eq!(status, 200);
    let results: Vec<_> = reply["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| (o["result"].as_str().unwrap(), o["error"].as_u64()))
        .collect();
    assert_eq!(
        results,
        [("upload", None), ("refused", Some(507)), ("existing", None)]
    );
    assert_eq!(storage(&app, &laptop).await["reservedBytes"], "1000");
    sqlx::query("UPDATE storage_objects SET reservation_expires_at=0 WHERE status='pending'")
        .execute(pool)
        .await
        .unwrap();
    objects::sweep(&server).await;
    assert_eq!(storage(&app, &laptop).await["reservedBytes"], "0");
    assert_eq!(std::fs::read_dir(&files).unwrap().count(), 4);

    // Adding a device: hello, answer, outcome.
    // The note that the vault moved: read with the heads, taken away again.
    let moved = format!("/v1/vaults/{id}/moved");
    assert_eq!(
        send(&app, "PUT", &moved, &laptop, b"sealed".to_vec())
            .await
            .0,
        200
    );
    assert_eq!(next_event(&mut events).await["type"], "vault.changed");
    let seen = parse(
        &call(&app, &format!("/v1/vaults/{id}/state"), &phone, None)
            .await
            .1,
    );
    assert_eq!(seen["moved"], STANDARD.encode(b"sealed"));
    assert_eq!(
        send(&app, "DELETE", &moved, &laptop, Vec::new()).await.0,
        200
    );
    assert_eq!(next_event(&mut events).await["type"], "vault.changed");
    let seen = parse(
        &call(&app, &format!("/v1/vaults/{id}/state"), &phone, None)
            .await
            .1,
    );
    assert!(seen["moved"].is_null());
    assert_eq!(send(&app, "PUT", &moved, &laptop, Vec::new()).await.0, 400);

    // A device removed from the vault, by a member and not by a stranger.
    let invite = auth::new_code(&db, None, None, 60).await.unwrap();
    let (stranger, _) = sign_in(&app, &invite).await;
    check_removed(&app, &id, &laptop, &phone, &stranger).await;
    assert_eq!(next_event(&mut events).await["type"], "vault.changed");
    quiet(&mut events).await;

    let pairing = format!("/v1/vaults/{id}/pairings/{}", "9".repeat(32));
    assert_eq!(
        send(&app, "PUT", &pairing, &phone, b"hello".to_vec())
            .await
            .0,
        201
    );
    let waiting = parse(
        &call(&app, &format!("/v1/vaults/{id}/pairings"), &laptop, None)
            .await
            .1,
    );
    assert_eq!(waiting["pairings"][0]["hello"], STANDARD.encode(b"hello"));
    assert_eq!(
        parse(
            &call(&app, &format!("/v1/vaults/{id}/pairings"), &phone, None)
                .await
                .1
        )["pairings"],
        json!([])
    );
    assert_eq!(
        call(&app, &format!("{pairing}/answer"), &phone, None)
            .await
            .0,
        404
    );
    assert_eq!(
        send(
            &app,
            "PUT",
            &format!("{pairing}/answer"),
            &phone,
            b"self".to_vec()
        )
        .await
        .0,
        409
    );
    assert_eq!(
        send(
            &app,
            "PUT",
            &format!("{pairing}/answer"),
            &laptop,
            b"answer".to_vec()
        )
        .await
        .0,
        204
    );
    assert_eq!(
        call(&app, &format!("{pairing}/answer"), &phone, None).await,
        (200, b"answer".to_vec())
    );
    assert_eq!(
        send(
            &app,
            "PUT",
            &format!("{pairing}/done"),
            &phone,
            b"ok".to_vec()
        )
        .await
        .0,
        204
    );
    assert_eq!(
        call(&app, &format!("{pairing}/done"), &laptop, None).await,
        (200, b"ok".to_vec())
    );
    assert_eq!(send(&app, "DELETE", &pairing, &laptop, vec![]).await.0, 204);
    assert_eq!(
        call(&app, &format!("{pairing}/answer"), &phone, None)
            .await
            .0,
        410
    );

    // Sessions: a refresh replaces the access token (its stream ends); a
    // revoked device and a signed-out one are let in no more.
    let (status, body) = send(&app, "POST", "/v1/session/refresh", &laptop_refresh, vec![]).await;
    assert_eq!(status, 200);
    let renewed = parse(&body);
    assert!(renewed["refreshExpiresIn"].as_i64().unwrap() > 30 * 86400 - 60);
    assert_eq!(renewed["expiresIn"], 3600);
    assert_eq!(call(&app, "/v1/session", &laptop, None).await.0, 401);
    // That answer never arrived: asked again, what it gave is void; the old
    // token is spent once the new access token is used.
    let again = || send(&app, "POST", "/v1/session/refresh", &laptop_refresh, vec![]);
    let (status, body) = again().await;
    assert_eq!(status, 200);
    let lost = renewed;
    let renewed = parse(&body);
    let lost = lost["accessToken"].as_str().unwrap();
    assert_eq!(call(&app, "/v1/session", lost, None).await.0, 401);
    // Asked who it is, before an older app has saved the new ones: not yet.
    let used = renewed["accessToken"].as_str().unwrap();
    assert_eq!(call(&app, "/v1/session", used, None).await.0, 200);
    let (status, body) = again().await;
    assert_eq!(status, 200);
    let renewed = parse(&body);
    let used = renewed["accessToken"].as_str().unwrap();
    assert_eq!(call(&app, "/v1/devices", used, None).await.0, 200);
    assert_eq!(again().await.0, 401);
    let laptop = renewed["accessToken"].as_str().unwrap().to_owned();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap(),
        Some(Ok(Message::Close(_)))
    ));
    let phone_id: Uuid = other["deviceId"].as_str().unwrap().parse().unwrap();
    assert_eq!(revoke_device(&app, &laptop, phone_id).await, 204);
    assert_eq!(call(&app, "/v1/session", &phone, None).await.0, 401);
    assert_eq!(
        parse(&call(&app, "/v1/devices", &laptop, None).await.1)["devices"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        send(&app, "DELETE", "/v1/session", &laptop, vec![]).await.0,
        204
    );
    assert_eq!(call(&app, "/v1/session", &laptop, None).await.0, 401);

    // An invitation makes another account, which sees none of these vaults.
    let invite = auth::new_code(&db, None, None, 60).await.unwrap();
    let (guest, _) = sign_in(&app, &invite).await;
    let guest_session = parse(&call(&app, "/v1/session", &guest, None).await.1);
    assert_ne!(guest_session["accountId"], me["accountId"]);
    assert_eq!(
        call(&app, "/v1/vaults", &guest, None).await.1,
        br#"{"vaults":[]}"#
    );
    assert_eq!(state(&app, &id, &guest, "").await.0, 404);

    task.abort();
    drop(app);
    let Db::Lite(pool) = db else { unreachable!() };
    pool.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}

/// A file that holds something else is never taken over.
#[tokio::test]
async fn sqlite_refuses_a_foreign_file() {
    let dir = scratch();
    let url = format!("sqlite://{}", dir.join("other.db").display());
    let pool = db::open_sqlite(&url).await.unwrap();
    sqlx::query("CREATE TABLE notes (body TEXT)")
        .execute(&pool)
        .await
        .unwrap();
    let error = migrate::run(&Db::Lite(pool.clone())).await.unwrap_err();
    assert!(error.to_string().contains("other tables"));
    pool.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}

/// A change wakes the account's other devices that gave a push token, in
/// one push for the changes of the next moments, never the one writing;
/// a device signed out is woken no more.
#[tokio::test]
async fn sqlite_push() {
    let dir = scratch();
    let url = format!("sqlite://{}", dir.join("sync.db").display());
    let db = Db::Lite(db::open_sqlite(&url).await.unwrap());
    migrate::run(&db).await.unwrap();
    let files = dir.join("files");
    std::fs::create_dir_all(&files).unwrap();
    let first = auth::first_code(&db).await.unwrap().unwrap();
    let (tx, mut pushed) = tokio::sync::mpsc::unbounded_channel();
    let app = router(App {
        events: events::Hub::default(),
        push: Some(push::Push::start(db.clone(), push::Gateway::Record(tx))),
        db: db.clone(),
        storage: storage::Storage::disk(files),
        transfer: objects::Transfer::DEFAULT,
        auth: Arc::new(auth::Auth::codes(auth::Codes { quota: None })),
    });
    assert_eq!(
        parse(&call(&app, "/v1/info", "", None).await.1)["push"],
        json!(["apns"])
    );
    let (laptop, _) = sign_in(&app, &first).await;
    let made = parse(
        &call(&app, "/v1/session/codes", &laptop, Some(json!({})))
            .await
            .1,
    );
    let (phone, _) = sign_in(&app, made["code"].as_str().unwrap()).await;
    let phone_id: Uuid = parse(&call(&app, "/v1/session", &phone, None).await.1)["deviceId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let token = |t: &str, env: &str| json!({"service":"apns","token":t,"environment":env});
    for bad in [
        token("zz", "sandbox"),
        token("", "sandbox"),
        token("ab", "staging"),
        json!({"service":"fcm","token":"ab","environment":"sandbox"}),
    ] {
        assert_eq!(
            json_put(&app, "/v1/push", &phone, &bad).await.0,
            400,
            "{bad}"
        );
    }
    let mine = token(&"ab".repeat(32), "sandbox");
    assert_eq!(json_put(&app, "/v1/push", &phone, &mine).await.0, 204);
    assert_eq!(
        json_put(&app, "/v1/push", &phone, &mine).await.0,
        204,
        "again"
    );
    let laptops = token(&"cd".repeat(32), "production");
    assert_eq!(json_put(&app, "/v1/push", &laptop, &laptops).await.0, 204);

    let (status, body) = call(&app, "/v1/vaults", &laptop, Some(payload(&"01".repeat(16)))).await;
    assert_eq!(status, 201);
    let id = parse(&body)["id"].as_str().unwrap().to_owned();
    assert_eq!(register(&app, &id, &laptop, 1).await.0, 200);
    let head = format!("/v1/vaults/{id}/heads/{:032x}", 1);
    let publication = json!({"expectedVersion":"0","keyEpoch":1,"operationId":Uuid::from_u128(7),"head":STANDARD.encode(b"head")});
    assert_eq!(json_put(&app, &head, &laptop, &publication).await.0, 200);
    // The two changes, one push, to the phone only.
    let (to, body) = tokio::time::timeout(Duration::from_secs(5), pushed.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        format!("{to:?}"),
        format!(
            "Recipient {{ device: {phone_id}, token: {:?}, sandbox: true }}",
            vec![0xabu8; 32]
        )
    );
    assert_eq!(
        body,
        json!({"aps":{"content-available":1},"vaults":[id.as_str()]})
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(3), pushed.recv())
            .await
            .is_err(),
        "nothing more"
    );

    // Signed out: its token goes with it.
    assert_eq!(
        send(&app, "DELETE", "/v1/session", &phone, Vec::new())
            .await
            .0,
        204
    );
    let Db::Lite(pool) = &db else { unreachable!() };
    let left: Vec<Uuid> = sqlx::query_scalar("SELECT device_id FROM push_tokens")
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(left.len(), 1, "the laptop's");
    assert_ne!(left[0], phone_id);
    assert_eq!(
        send(&app, "DELETE", "/v1/push", &laptop, Vec::new())
            .await
            .0,
        204
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM push_tokens")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The object flow on disk (`/v1/blobs`) and on an S3 bucket (presigned
/// URLs), each with its malformed requests and its run-out grants.
#[tokio::test]
async fn sqlite_direct_transfer() {
    let dir = scratch();
    let url = format!("sqlite://{}", dir.join("sync.db").display());
    let db = Db::Lite(db::open_sqlite(&url).await.unwrap());
    migrate::run(&db).await.unwrap();
    let files = dir.join("files");
    std::fs::create_dir_all(&files).unwrap();
    let first = auth::first_code(&db).await.unwrap().unwrap();
    let auth = Arc::new(auth::Auth::codes(auth::Codes {
        quota: Some(100_000),
    }));
    let disk = App {
        events: events::Hub::default(),
        push: None,
        db: db.clone(),
        storage: storage::Storage::disk(files.clone()),
        transfer: objects::Transfer::DEFAULT,
        auth,
    };
    let app = router(disk.clone());
    let (owner, _) = sign_in(&app, &first).await;
    let invited = auth::new_code(&db, None, None, 60).await.unwrap();
    let (stranger, _) = sign_in(&app, &invited).await;
    let (status, body) = call(&app, "/v1/vaults", &owner, Some(payload(&"07".repeat(16)))).await;
    assert_eq!(status, 201);
    let vault = parse(&body)["id"].as_str().unwrap().to_owned();
    transfer::malformed(&app, &vault, &owner).await;
    transfer::direct(&disk, &vault, &owner, &stranger, false).await;
    // What is on disk: the one object kept, no partial file left.
    let names: Vec<String> = std::fs::read_dir(&files)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");

    // The same server with its files in a bucket.
    let (port, task, blobs) = transfer::s3_double(true).await;
    let bucket = App {
        storage: transfer::s3_storage(port),
        ..disk
    };
    let app = router(bucket.clone());
    transfer::no_blobs_on_s3(&app).await;
    let (status, body) = call(
        &app,
        "/v1/vaults",
        &stranger,
        Some(payload(&"08".repeat(16))),
    )
    .await;
    assert_eq!(status, 201);
    let vault = parse(&body)["id"].as_str().unwrap().to_owned();
    transfer::direct(&bucket, &vault, &stranger, &owner, true).await;
    assert_eq!(blobs.lock().unwrap().len(), 1);
    task.abort();
    std::fs::remove_dir_all(&dir).unwrap();
}
