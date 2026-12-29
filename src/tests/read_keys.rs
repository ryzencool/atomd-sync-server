//! Read keys: one vault, reading only, until deleted. On both databases.
use super::{sqlite::sign_in, *};

const DAY: i64 = 86_400_000;

async fn request(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: impl Into<Body>,
) -> (u16, Vec<u8>) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(body.into())
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, body.to_vec())
}

fn parse(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap()
}

/// A new key for `vault`: its ID and the key.
pub(super) async fn make(app: &Router, vault: &str, token: &str, name: &str) -> (String, String) {
    let path = format!("/v1/vaults/{vault}/read-keys");
    let (status, body) = call(app, &path, token, Some(json!({ "name": name }))).await;
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    let made = parse(&body);
    (
        made["id"].as_str().unwrap().to_owned(),
        made["key"].as_str().unwrap().to_owned(),
    )
}

async fn list(app: &Router, vault: &str, token: &str) -> Vec<Value> {
    let (status, body) = call(app, &format!("/v1/vaults/{vault}/read-keys"), token, None).await;
    assert_eq!(status, 200);
    parse(&body)["keys"].as_array().unwrap().clone()
}

async fn end(app: &Router, vault: &str, token: &str, id: &str) -> u16 {
    let path = format!("/v1/vaults/{vault}/read-keys/{id}");
    request(app, "DELETE", &path, token, Body::empty()).await.0
}

/// Reads the vault each way a key may: every status.
async fn reads(app: &Router, vault: &str, token: &str) -> [u16; 4] {
    let at = format!("/v1/vaults/{vault}");
    let record = format!("{at}/records/{}", URL_SAFE_NO_PAD.encode("keys/vault.key"));
    let keys = json!({ "keys": [format!("packs/{}", "ab".repeat(16))] });
    [
        call(app, &format!("{at}/state"), token, None).await.0,
        call(app, &record, token, None).await.0,
        call(app, &format!("{at}/entries?prefix=packs/"), token, None)
            .await
            .0,
        call(app, &format!("{at}/objects/download"), token, Some(keys))
            .await
            .0,
    ]
}

/// Every path the router has, read from its source: a route added later
/// is walked too.
fn paths() -> Vec<&'static str> {
    let source = include_str!("../main.rs");
    let from = source.find("fn router(").unwrap();
    let router = &source[from..from + source[from..].find("\n}\n").unwrap()];
    let paths: Vec<_> = router
        .split('"')
        .skip(1)
        .step_by(2)
        .filter(|s| s.starts_with('/'))
        .collect();
    assert!(paths.len() >= 29, "{paths:?}");
    paths
}

/// Tries `key`, good for `vault`, on every route with every method, each
/// with a body it would take: only reading the vault answers.
async fn walk(app: &Router, vault: &str, key: &str, key_id: &str) {
    let object = format!("packs/{}", "ab".repeat(16));
    let record = URL_SAFE_NO_PAD.encode("keys/vault.key");
    let mut answered = Vec::new();
    for pattern in paths() {
        let path = if pattern.contains("/read-keys/") {
            pattern.replace("{key}", key_id)
        } else {
            pattern.replace("{key}", &record)
        };
        let path = path
            .replace("{device}", &format!("{:032x}", 1))
            .replace("{pairing}", &"9".repeat(32))
            .replace("{token}", "nope");
        let path = if pattern.starts_with("/v1/vaults/") {
            path.replace("{id}", vault)
        } else if pattern.starts_with("/v1/devices/") {
            path.replace("{id}", &Uuid::max().to_string())
        } else {
            path.replace("{id}", &"0".repeat(64))
        };
        for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"] {
            let body = match (method, pattern) {
                ("POST", "/v1/vaults") => payload(&"0f".repeat(16)),
                ("PUT", "/v1/push") => {
                    json!({"service":"apns","token":"ab","environment":"sandbox"})
                }
                ("PUT", "/v1/vaults/{id}/devices/{device}") => {
                    json!({"record":STANDARD.encode(b"record")})
                }
                ("PUT", "/v1/vaults/{id}/heads/{device}") => {
                    json!({"expectedVersion":"0","keyEpoch":1,
                    "operationId":Uuid::max(),"head":STANDARD.encode(b"head")})
                }
                ("POST", "/v1/vaults/{id}/objects/prepare") => {
                    json!({"objects":[{"key":object,"size":"5"}]})
                }
                ("POST", "/v1/vaults/{id}/objects/complete") => {
                    json!({"uploads":[{"key":object,"uploadId":Uuid::max()}]})
                }
                ("POST", "/v1/vaults/{id}/objects/download") => json!({ "keys": [object] }),
                ("POST", "/v1/vaults/{id}/read-keys") => json!({"name":"more"}),
                _ => json!({}),
            };
            let query = if pattern.ends_with("/entries") {
                "?prefix=packs/"
            } else {
                ""
            };
            let status = request(
                app,
                method,
                &format!("{path}{query}"),
                key,
                body.to_string(),
            )
            .await
            .0;
            if status == 200 || status == 204 {
                answered.push(format!("{method} {pattern}"));
                continue;
            }
            let expected = match pattern {
                // No session at all: a signed URL's token, a signed body
                // (the route is there only with billing on).
                "/v1/blobs/{token}" => [403, 405],
                "/v1/billing/hook" => [404, 404],
                // Not an upgrade; `scenario` tries a real one.
                "/v1/events" => [400, 405],
                _ => [401, 405],
            };
            assert!(expected.contains(&status), "{method} {pattern}: {status}");
        }
    }
    let public = ["/readyz", "/v1/info"];
    let reading = ["records/{key}", "state", "entries"].map(|r| format!("/v1/vaults/{{id}}/{r}"));
    let mut expected: Vec<_> = public
        .into_iter()
        .chain(reading.iter().map(String::as_str))
        .flat_map(|p| [format!("GET {p}"), format!("HEAD {p}")])
        .collect();
    expected.push("POST /v1/vaults/{id}/objects/download".into());
    expected.sort();
    answered.sort();
    assert_eq!(answered, expected);
}

#[tokio::test]
async fn sqlite_read_keys() {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).unwrap();
    let dir = env::temp_dir().join(format!("atomd-read-keys-{}", hex::encode(bytes)));
    let url = format!("sqlite://{}", dir.join("sync.db").display());
    let db = Db::Lite(db::open_sqlite(&url).await.unwrap());
    migrate::run(&db).await.unwrap();
    let files = dir.join("files");
    std::fs::create_dir_all(&files).unwrap();
    scenario(db, &files).await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Everything about read keys on `db` (SQLite, or a PostgreSQL schema of
/// its own), files under `root`.
pub(super) async fn scenario(db: Db, root: &Path) {
    let (pushes, _pushed) = tokio::sync::mpsc::unbounded_channel();
    let app = router(App {
        events: events::Hub::default(),
        push: Some(push::Push::start(db.clone(), push::Gateway::Record(pushes))),
        db: db.clone(),
        storage: storage::Storage::disk(root.to_owned()),
        transfer: objects::Transfer::DEFAULT,
        auth: Arc::new(auth::Auth::codes(auth::Codes {
            quota: Some(100_000),
        })),
    });
    let info = parse(&call(&app, "/v1/info", "", None).await.1);
    assert_eq!(info["readKeys"], true);
    let mut tokens = Vec::new();
    for _ in 0..2 {
        let code = auth::new_code(&db, None, None, 60).await.unwrap();
        tokens.push(sign_in(&app, &code).await.0);
    }
    let [owner, stranger] = <[String; 2]>::try_from(tokens).unwrap();
    let made = call(&app, "/v1/session/codes", &owner, Some(json!({}))).await;
    let (phone, _) = sign_in(&app, parse(&made.1)["code"].as_str().unwrap()).await;
    let me = parse(&call(&app, "/v1/session", &owner, None).await.1);
    let account: Uuid = me["accountId"].as_str().unwrap().parse().unwrap();
    let mut vaults = Vec::new();
    for sync_id in ["0a", "0b"] {
        let new = payload(&sync_id.repeat(16));
        let (status, body) = call(&app, "/v1/vaults", &owner, Some(new)).await;
        assert_eq!(status, 201);
        vaults.push(parse(&body)["id"].as_str().unwrap().to_owned());
    }
    let (vault, other) = (vaults[0].as_str(), vaults[1].as_str());
    let object = format!("packs/{}", "ab".repeat(16));
    assert_eq!(
        transfer::store(&app, vault, &owner, &object, vec![5; 70]).await,
        201
    );
    assert_eq!(register(&app, vault, &owner, 1).await.0, 200);

    // Made: the key is in this answer and nowhere else.
    let at = format!("/v1/vaults/{vault}/read-keys");
    assert!(list(&app, vault, &owner).await.is_empty());
    let (status, body) = call(&app, &at, &owner, Some(json!({"name":"  AI \u{3000}"}))).await;
    assert_eq!(status, 201);
    let made = parse(&body);
    assert_eq!(made.as_object().unwrap().len(), 4);
    let (id, key) = (made["id"].as_str().unwrap(), made["key"].as_str().unwrap());
    assert!(key.len() == 68 && key.starts_with("atr_"));
    assert!(key[4..].bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(made["name"], "AI");
    let created: i64 = made["createdAt"].as_str().unwrap().parse().unwrap();
    assert!((created - now_ms()).abs() < 60_000);
    let listed = list(&app, vault, &phone).await;
    assert_eq!(
        listed,
        [
            json!({"id":id,"name":"AI","createdAt":made["createdAt"],"lastUsedAt":null,
            "device":{"id":me["deviceId"],"current":false,"syncDevices":[format!("{:032x}", 1)]}})
        ]
    );
    let hash: Vec<u8> = sql!("SELECT key_hash FROM vault_read_keys WHERE name='AI'")
        .scalar(&db)
        .await
        .unwrap();
    assert_eq!(hash, token_hash(key));

    // It reads the vault as a device does.
    assert_eq!(reads(&app, vault, key).await, [200; 4]);
    for path in [
        format!("/v1/vaults/{vault}/state"),
        format!("/v1/vaults/{vault}/entries?prefix=packs/"),
        format!(
            "/v1/vaults/{vault}/records/{}",
            URL_SAFE_NO_PAD.encode("format")
        ),
    ] {
        assert_eq!(
            call(&app, &path, key, None).await,
            call(&app, &path, &owner, None).await
        );
    }
    let (_, tag, _) = state(&app, vault, key, "").await;
    assert_eq!(state(&app, vault, key, &tag).await.0, 304);
    assert_eq!(
        transfer::fetch(&app, vault, key, &object).await,
        (200, vec![5; 70])
    );

    // The use is written once an hour at most.
    let used = async || -> Option<i64> {
        list(&app, vault, &owner).await[0]["lastUsedAt"]
            .as_str()
            .map(|ms| ms.parse().unwrap())
    };
    let first = used().await.unwrap();
    assert!((first - now_ms()).abs() < 60_000);
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(reads(&app, vault, key).await, [200; 4]);
    assert_eq!(used().await, Some(first));
    for (ago, moves) in [("59 minutes", false), ("61 minutes", true)] {
        match ago {
            "59 minutes" => sql!(
                "UPDATE vault_read_keys SET last_used_at=clock_timestamp()-interval '59 minutes'"
            ),
            _ => sql!(
                "UPDATE vault_read_keys SET last_used_at=clock_timestamp()-interval '61 minutes'"
            ),
        }
        .execute(&db)
        .await
        .unwrap();
        let set = used().await;
        assert_eq!(reads(&app, vault, key).await, [200; 4]);
        assert_eq!(used().await != set, moves, "{ago}");
    }

    // Nothing else, whatever it asks.
    let before = state(&app, vault, &owner, "").await;
    walk(&app, vault, key, id).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws = format!("ws://{}/v1/events", listener.local_addr().unwrap());
    let http = app.clone();
    let task = tokio::spawn(async move { axum::serve(listener, http).await.unwrap() });
    rejected(&ws, key, 401).await;
    task.abort();
    assert_eq!(state(&app, vault, &owner, "").await, before);
    assert_eq!(list(&app, vault, &owner).await.len(), 1);
    // Not the account's other vault, nor one that is not there.
    let nowhere = Uuid::max().to_string();
    assert_eq!(reads(&app, other, key).await, [404; 4]);
    assert_eq!(reads(&app, &nowhere, key).await, [404; 4]);
    // Not quite the key.
    let shouted = format!("atr_{}", key[4..].to_uppercase());
    let unknown = format!("atr_{}", "0".repeat(64));
    for bad in [
        &key[4..],
        &key[..67],
        &format!("{key}0"),
        &shouted,
        &unknown,
    ] {
        assert_eq!(reads(&app, vault, bad).await, [401; 4], "{bad}");
    }
    let twice = Request::get(format!("/v1/vaults/{vault}/state"))
        .header("authorization", format!("Bearer {key}"))
        .header("authorization", format!("Bearer {key}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(twice).await.unwrap().status(), 401);

    // Names, and who may ask.
    let long = "字".repeat(64);
    let (long_id, _) = make(&app, vault, &owner, &format!(" {long} ")).await;
    assert_eq!(list(&app, vault, &owner).await[1]["name"], long);
    let too_long = format!("{long}字");
    for (body, expected) in [
        (json!({"name":""}), 400),
        (json!({"name":" \u{3000}\n"}), 400),
        (json!({ "name": too_long }), 400),
        (json!({"name":"a\0b"}), 400),
        (json!({}), 422),
        (json!({"name":1}), 422),
        (json!({"name":"x","vault":other}), 422),
    ] {
        let status = call(&app, &at, &owner, Some(body.clone())).await.0;
        assert_eq!(status, expected, "{body}");
    }
    let name = Some(json!({"name":"x"}));
    assert_eq!(call(&app, &at, &stranger, name.clone()).await.0, 404);
    assert_eq!(call(&app, &at, "bad", name).await.0, 401);
    assert_eq!(call(&app, &at, &stranger, None).await.0, 404);
    assert_eq!(call(&app, &at, "bad", None).await.0, 401);
    assert_eq!(end(&app, vault, &stranger, id).await, 404);
    assert_eq!(end(&app, vault, "bad", id).await, 401);
    assert_eq!(end(&app, vault, &owner, "not-an-id").await, 400);
    // Through another vault of the account: not that vault's key.
    assert_eq!(end(&app, other, &owner, id).await, 204);
    assert_eq!(reads(&app, vault, key).await, [200; 4]);

    // Deleted: over at once, and once more is fine.
    for _ in 0..2 {
        assert_eq!(end(&app, vault, &phone, id).await, 204);
        assert_eq!(reads(&app, vault, key).await, [401; 4]);
        assert_eq!(reads(&app, other, key).await, [401; 4]);
    }
    assert_eq!(end(&app, vault, &owner, &long_id).await, 204);

    // Ten at once per vault, also when asked for together.
    let asked = (0..12).map(|n| {
        let (app, at, owner) = (app.clone(), at.clone(), owner.clone());
        tokio::spawn(async move {
            call(&app, &at, &owner, Some(json!({"name":format!("key {n}")})))
                .await
                .0
        })
    });
    let mut statuses = Vec::new();
    for asked in asked.collect::<Vec<_>>() {
        statuses.push(asked.await.unwrap());
    }
    statuses.sort();
    assert_eq!(statuses, [[201; 10].as_slice(), &[409; 2]].concat());
    let ten = list(&app, vault, &owner).await;
    assert_eq!(ten.len(), 10);
    make(&app, other, &owner, "the other vault has its own ten").await;
    for made in &ten {
        assert_eq!(
            end(&app, vault, &owner, made["id"].as_str().unwrap()).await,
            204
        );
    }

    // What ends a device's reading ends a key's; what does not, does not.
    let (_, key) = make(&app, vault, &phone, "phone's").await;
    let phone_id = parse(&call(&app, "/v1/session", &phone, None).await.1)["deviceId"].clone();
    let phone_id: Uuid = phone_id.as_str().unwrap().parse().unwrap();
    assert_eq!(revoke_device(&app, &owner, phone_id).await, 204);
    assert_eq!(reads(&app, vault, &key).await, [401; 4]);
    maker_removed(&app, &db, vault, other, &owner).await;
    let (_, key) = make(&app, vault, &owner, "owner's").await;
    let vault_id: Uuid = vault.parse().unwrap();
    // Storage paid for until yesterday: no writes, still read.
    let until = async |ms: Option<i64>| {
        sql!(
            pg: "UPDATE storage_accounts SET writable_until=to_timestamp($2::bigint/1000.0) WHERE account_id=$1",
            sqlite: "UPDATE storage_accounts SET writable_until=$2 WHERE account_id=$1",
        )
        .bind(account)
        .bind(ms)
        .execute(&db)
        .await
        .unwrap();
    };
    until(Some(now_ms() - DAY)).await;
    assert_eq!(register(&app, vault, &owner, 1).await.0, 403);
    assert_eq!(reads(&app, vault, &owner).await, [200; 4]);
    assert_eq!(reads(&app, vault, &key).await, [200; 4]);
    until(None).await;
    for (off, on, device) in [
        (
            sql!("UPDATE accounts SET disabled_at=now() WHERE id=$1 AND $2=$2"),
            sql!("UPDATE accounts SET disabled_at=NULL WHERE id=$1 AND $2=$2"),
            401,
        ),
        (
            sql!("UPDATE vault_members SET revoked_at=now() WHERE account_id=$1 AND vault_id=$2"),
            sql!("UPDATE vault_members SET revoked_at=NULL WHERE account_id=$1 AND vault_id=$2"),
            404,
        ),
        (
            sql!("UPDATE vaults SET deleted_at=now() WHERE billing_account_id=$1 AND id=$2"),
            sql!("UPDATE vaults SET deleted_at=NULL WHERE billing_account_id=$1 AND id=$2"),
            404,
        ),
    ] {
        let changed = async |query: db::Query| {
            let n = query.bind(account).bind(vault_id).execute(&db).await;
            assert_eq!(n.unwrap(), 1);
        };
        changed(off).await;
        assert_eq!(reads(&app, vault, &owner).await, [device; 4]);
        assert_eq!(reads(&app, vault, &key).await, [401; 4]);
        changed(on).await;
        assert_eq!(reads(&app, vault, &key).await, [200; 4]);
    }
    // The membership's row gone: the key's with it.
    sql!("DELETE FROM vault_heads WHERE vault_id=$1")
        .bind(vault_id)
        .execute(&db)
        .await
        .unwrap();
    sql!("DELETE FROM vault_members WHERE vault_id=$1")
        .bind(vault_id)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(reads(&app, vault, &key).await, [401; 4]);
    let left: i64 = sql!("SELECT count(*) FROM vault_read_keys WHERE vault_id=$1")
        .bind(vault_id)
        .scalar(&db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

/// Another device of the owner's account: its session and installation.
async fn another(app: &Router, owner: &str) -> (String, String) {
    let made = call(app, "/v1/session/codes", owner, Some(json!({}))).await;
    let (token, _) = sign_in(app, parse(&made.1)["code"].as_str().unwrap()).await;
    let me = parse(&call(app, "/v1/session", &token, None).await.1);
    (token, me["deviceId"].as_str().unwrap().to_owned())
}

async fn mark(app: &Router, vault: &str, token: &str, n: u32) -> u16 {
    let path = format!("/v1/vaults/{vault}/devices/{n:032x}/removed");
    request(app, "PUT", &path, token, "mark").await.0
}

/// A key ends when another device removes the one that made it, and not
/// by what that one does itself.
async fn maker_removed(app: &Router, db: &Db, vault: &str, other: &str, owner: &str) {
    // Signs itself out, runs out, signs in again: the keys stay.
    let (first, device) = another(app, owner).await;
    let (_, key) = make(app, vault, &first, "mine").await;
    let gone = request(app, "DELETE", "/v1/session", &first, Body::empty()).await;
    assert_eq!(gone.0, 204);
    assert_eq!(reads(app, vault, &key).await, [200; 4]);
    let made = call(app, "/v1/session/codes", owner, Some(json!({}))).await;
    let code = parse(&made.1)["code"].as_str().unwrap().replace('-', "");
    let back = Some(json!({ "device": device }));
    let (status, body) = call(app, "/v1/session/exchange", &code, back).await;
    assert_eq!(status, 200);
    let tablet = parse(&body)["accessToken"].as_str().unwrap().to_owned();
    let listed = list(app, vault, &tablet).await;
    assert_eq!(
        listed[0]["device"],
        json!({"id":device,"current":true,"syncDevices":[]})
    );
    let id: Uuid = device.parse().unwrap();
    // Its session as good as run out, for a moment.
    let session = async |over: bool| {
        if over {
            sql!("UPDATE login_sessions SET access_until=access_until-interval '2 hours' WHERE device_id=$1")
        } else {
            sql!("UPDATE login_sessions SET access_until=access_until+interval '2 hours' WHERE device_id=$1")
        }
        .bind(id)
        .execute(db)
        .await
        .unwrap();
    };
    session(true).await;
    assert_eq!(call(app, "/v1/session", &tablet, None).await.0, 401);
    assert_eq!(reads(app, vault, &key).await, [200; 4]);
    session(false).await;
    // It marks its own vault device: the key stays. Another marks it, the
    // mark already there: over, to this vault alone, and no new one.
    assert_eq!(register(app, vault, &tablet, 20).await.0, 200);
    let (_, elsewhere) = make(app, other, &tablet, "elsewhere").await;
    let (_, owners) = make(app, vault, owner, "owner's").await;
    assert_eq!(mark(app, vault, &tablet, 20).await, 200);
    assert_eq!(reads(app, vault, &key).await, [200; 4]);
    // A vault device nobody registered here says nothing of anyone's.
    assert_eq!(mark(app, vault, owner, 99).await, 200);
    assert_eq!(reads(app, vault, &key).await, [200; 4]);
    assert_eq!(mark(app, vault, owner, 20).await, 200);
    assert_eq!(reads(app, vault, &key).await, [401; 4]);
    assert_eq!(reads(app, other, &elsewhere).await, [200; 4]);
    assert_eq!(reads(app, vault, &owners).await, [200; 4]);
    let more = format!("/v1/vaults/{vault}/read-keys");
    let name = Some(json!({"name":"x"}));
    assert_eq!(call(app, &more, &tablet, name).await.0, 403);
    // Joined again, as a new vault device: it may, until that one goes.
    assert_eq!(register(app, vault, &tablet, 21).await.0, 200);
    let (_, key) = make(app, vault, &tablet, "again").await;
    let listed = list(app, vault, owner).await;
    assert_eq!(
        listed[1]["device"],
        json!({"id":device,"current":false,
            "syncDevices":[format!("{:032x}", 20), format!("{:032x}", 21)]})
    );
    assert_eq!(mark(app, vault, owner, 21).await, 200);
    assert_eq!(reads(app, vault, &key).await, [401; 4]);
    // Signed out by another: its keys to every vault, nobody else's.
    assert_eq!(revoke_device(app, &tablet, id).await, 409);
    assert_eq!(reads(app, other, &elsewhere).await, [200; 4]);
    assert_eq!(revoke_device(app, owner, id).await, 204);
    assert_eq!(reads(app, other, &elsewhere).await, [401; 4]);
    assert_eq!(reads(app, vault, &owners).await, [200; 4]);

    // A key made in the same moment: whichever comes first, it is over.
    for round in 0..10u32 {
        let (token, device) = another(app, owner).await;
        assert_eq!(register(app, vault, &token, 30 + round).await.0, 200);
        let make = async || {
            let name = Some(json!({"name":"late"}));
            let (status, body) = call(app, &more, &token, name).await;
            (status, serde_json::from_slice::<Value>(&body).ok())
        };
        let ended = async |made: (u16, Option<Value>), refused: u16| {
            if made.0 != 201 {
                assert_eq!(made.0, refused);
                return;
            }
            let made = made.1.unwrap();
            let key = made["key"].as_str().unwrap();
            assert_eq!(reads(app, vault, key).await, [401; 4], "round {round}");
        };
        let (made, status) = tokio::join!(make(), mark(app, vault, owner, 30 + round));
        assert_eq!(status, 200);
        ended(made, 403).await;
        // Joined again, and signed out as it makes another.
        assert_eq!(register(app, vault, &token, 50 + round).await.0, 200);
        let (made, status) =
            tokio::join!(make(), revoke_device(app, owner, device.parse().unwrap()));
        assert_eq!(status, 204);
        ended(made, 401).await;
    }
    let listed = list(app, vault, owner).await;
    assert_eq!(listed.len(), 1, "{listed:?}");
    let left = listed[0]["id"].as_str().unwrap();
    assert_eq!(end(app, vault, owner, left).await, 204);
}

fn now_ms() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.unwrap().as_millis() as i64
}

/// A server of 0.6.1 brought up to date keeps what it holds, and may go
/// back as CHANGELOG.md says.
#[tokio::test]
async fn sqlite_upgrade_keeps_the_data() {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).unwrap();
    let dir = env::temp_dir().join(format!("atomd-upgrade-{}", hex::encode(bytes)));
    let url = format!("sqlite://{}", dir.join("sync.db").display());
    let pool = db::open_sqlite(&url).await.unwrap();
    let db = Db::Lite(pool.clone());
    migrate::run(&db).await.unwrap();
    let app = router(App {
        events: events::Hub::default(),
        push: None,
        db: db.clone(),
        storage: storage::Storage::disk(dir.join("files")),
        transfer: objects::Transfer::DEFAULT,
        auth: Arc::new(auth::Auth::codes(auth::Codes { quota: None })),
    });
    let code = auth::first_code(&db).await.unwrap().unwrap();
    let (token, _) = sign_in(&app, &code).await;
    let new = payload(&"0c".repeat(16));
    let vault = parse(&call(&app, "/v1/vaults", &token, Some(new)).await.1);
    let vault = vault["id"].as_str().unwrap();
    assert_eq!(register(&app, vault, &token, 1).await.0, 200);
    let before = state(&app, vault, &token, "").await;
    make(&app, vault, &token, "gone with the downgrade").await;
    sqlx::raw_sql(
        "DROP TABLE vault_read_keys; DROP TABLE download_days;
        DELETE FROM schema_migrations WHERE version IN (9, 10);",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(call(&app, "/readyz", "", None).await.0, 503);
    assert_eq!(migrate::run(&db).await.unwrap(), 2);
    assert_eq!(call(&app, "/readyz", "", None).await.0, 204);
    assert_eq!(state(&app, vault, &token, "").await, before);
    let (_, key) = make(&app, vault, &token, "new").await;
    assert_eq!(reads(&app, vault, &key).await, [200; 4]);
    pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}
