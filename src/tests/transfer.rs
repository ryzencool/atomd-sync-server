//! Objects as a device moves them: prepare, send the bytes to the URL it
//! was handed (exactly its method and headers, never a session),
//! complete; ask for download URLs, fetch. On disk and on an S3 double
//! that checks the presigned signatures as a bucket does.
use super::*;
use axum::{
    body::Bytes,
    extract::Path as RoutePath,
    http::{Method, Uri},
};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) async fn post(app: &Router, path: &str, token: &str, body: Value) -> (u16, Value) {
    let (status, bytes) = call(app, path, token, Some(body)).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Sends `method` to a URL the server handed out, with exactly `headers`
/// (a JSON object): `/v1/blobs/…` on this server through the router,
/// any other over the network. Never a session.
pub(super) async fn send_to(
    app: &Router,
    method: &str,
    url: &str,
    headers: &Value,
    body: Vec<u8>,
) -> (u16, Vec<u8>) {
    let pairs: Vec<(String, String)> = headers
        .as_object()
        .map(|h| {
            h.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        pairs.iter().all(|(k, _)| k != "authorization"),
        "no session goes to a grant"
    );
    if url.starts_with("/v1/") {
        let mut req = Request::builder().method(method).uri(url);
        for (k, v) in &pairs {
            req = req.header(k, v);
        }
        let response = app
            .clone()
            .oneshot(req.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 16 << 20).await.unwrap();
        return (status, bytes.to_vec());
    }
    let client = crate::http_client().build().unwrap();
    let mut req = client.request(method.parse().unwrap(), url);
    for (k, v) in &pairs {
        // The length comes with the body (and is checked against the signed one).
        if k != "content-length" {
            req = req.header(k, v);
        }
    }
    let response = req.body(body).send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.bytes().await.unwrap().to_vec())
}

pub(super) fn prepare_path(vault: &str) -> String {
    format!("/v1/vaults/{vault}/objects/prepare")
}
pub(super) fn complete_path(vault: &str) -> String {
    format!("/v1/vaults/{vault}/objects/complete")
}
pub(super) fn download_path(vault: &str) -> String {
    format!("/v1/vaults/{vault}/objects/download")
}

/// Uploads `bytes` as `key` the way a device does: 201 sent and ready,
/// 204 ready already, else the refusal (409, 507) or the failing step's
/// status.
pub(super) async fn store(
    app: &Router,
    vault: &str,
    token: &str,
    key: &str,
    bytes: Vec<u8>,
) -> u16 {
    let wanted = json!({"objects":[{"key":key,"size":bytes.len().to_string()}]});
    let (status, reply) = post(app, &prepare_path(vault), token, wanted).await;
    if status != 200 {
        return status;
    }
    let item = &reply["objects"][0];
    assert_eq!(item["key"], key);
    match item["result"].as_str().unwrap() {
        "existing" => return 204,
        "refused" => return item["error"].as_u64().unwrap() as u16,
        result => assert_eq!(result, "upload"),
    }
    assert_eq!(item["method"], "PUT");
    let url = item["url"].as_str().unwrap();
    let (sent, _) = send_to(app, "PUT", url, &item["headers"], bytes).await;
    // 412: another copy of the same upload landed first.
    if !(200..300).contains(&sent) && sent != 412 {
        return sent;
    }
    let done = json!({"uploads":[{"key":key,"uploadId":item["uploadId"]}]});
    let (status, reply) = post(app, &complete_path(vault), token, done).await;
    if status != 200 {
        return status;
    }
    match reply["uploads"][0]["result"].as_str().unwrap() {
        "ready" => 201,
        _ => reply["uploads"][0]["error"].as_u64().unwrap() as u16,
    }
}

/// Reads `key` the way a device does: (200, bytes), or (404, nothing).
pub(super) async fn fetch(app: &Router, vault: &str, token: &str, key: &str) -> (u16, Vec<u8>) {
    let (status, reply) = post(app, &download_path(vault), token, json!({"keys":[key]})).await;
    if status != 200 {
        return (status, Vec::new());
    }
    let item = &reply["objects"][0];
    assert_eq!(item["key"], key);
    if item["result"] == "missing" {
        return (404, Vec::new());
    }
    let (status, bytes) = send_to(
        app,
        "GET",
        item["url"].as_str().unwrap(),
        &json!({}),
        Vec::new(),
    )
    .await;
    if status == 200 {
        assert_eq!(item["size"], bytes.len().to_string());
    }
    (status, bytes)
}

async fn usage(app: &Router, token: &str) -> (u64, u64) {
    let s = storage(app, token).await;
    (
        s["usedBytes"].as_str().unwrap().parse().unwrap(),
        s["reservedBytes"].as_str().unwrap().parse().unwrap(),
    )
}

/// The object flow against `state`'s storage, black box but for the
/// sweeper (called rather than waited for) and the storage itself
/// (asked whether a given-back upload's bytes are gone). `token` may
/// write `vault`; `outsider` is no member.
/// `versioned`: the files are in a bucket keeping versions, where an
/// upload URL can write over a name (a new version) but downloads stay
/// on the version made ready.
pub(super) async fn direct(state: &App, vault: &str, token: &str, outsider: &str, versioned: bool) {
    let app = router(state.clone());
    let pack = |c: char| format!("packs/{}", c.to_string().repeat(32));
    let (used, reserved) = usage(&app, token).await;

    // A grant: fixed length, a deadline, no session.
    let key = pack('1');
    let (status, reply) = post(
        &app,
        &prepare_path(vault),
        token,
        json!({"objects":[{"key":key,"size":"5"}]}),
    )
    .await;
    assert_eq!(status, 200, "{reply}");
    let grant = reply["objects"][0].clone();
    assert_eq!(grant["result"], "upload");
    assert_eq!(grant["method"], "PUT");
    assert_eq!(grant["headers"]["content-length"], "5");
    let upload: Uuid = grant["uploadId"].as_str().unwrap().parse().unwrap();
    let until: u64 = grant["expiresAt"].as_str().unwrap().parse().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let life = state.transfer.grant.as_millis() as u64;
    assert!(until > now && until <= now + life + 1000, "{until} {now}");
    assert_eq!(usage(&app, token).await, (used, reserved + 5));
    let url = grant["url"].as_str().unwrap();
    // Another length than the grant's: refused, nothing kept.
    let short = json!({"content-length":"4"});
    let (status, _) = send_to(&app, "PUT", url, &short, b"abcd".to_vec()).await;
    assert!(matches!(status, 400 | 403), "{status}");
    let done = json!({"uploads":[{"key":key,"uploadId":upload}]});
    let (status, reply) = post(&app, &complete_path(vault), token, done.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(
        reply,
        json!({"uploads":[{"key":key,"result":"failed","error":409}]})
    );
    // The grant's length: landed; completed once, counted once.
    let (status, _) = send_to(&app, "PUT", url, &grant["headers"], b"hello".to_vec()).await;
    assert!((200..300).contains(&status), "{status}");
    for _ in 0..2 {
        let (status, reply) = post(&app, &complete_path(vault), token, done.clone()).await;
        assert_eq!(status, 200);
        assert_eq!(reply, json!({"uploads":[{"key":key,"result":"ready"}]}));
    }
    assert_eq!(usage(&app, token).await, (used + 5, reserved));
    // The grant, still valid, cannot overwrite what is ready; in a
    // versioned bucket it can write a new version, never served.
    let (status, _) = send_to(&app, "PUT", url, &grant["headers"], b"HELLO".to_vec()).await;
    if versioned {
        assert!((200..300).contains(&status), "{status}");
    } else {
        assert_eq!(status, 412);
    }
    assert_eq!(
        fetch(&app, vault, token, &key).await,
        (200, b"hello".to_vec())
    );
    assert_eq!(
        store(&app, vault, token, &key, b"hello".to_vec()).await,
        204
    );
    assert_eq!(store(&app, vault, token, &key, b"hi".to_vec()).await, 409);
    // Download URLs: one per key, missing ones said so; a GET URL doesn't PUT.
    let (status, reply) = post(
        &app,
        &download_path(vault),
        token,
        json!({"keys":[key, pack('2')]}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(reply["objects"][0]["size"], "5");
    assert_eq!(
        reply["objects"][1],
        json!({"key":pack('2'),"result":"missing"})
    );
    let get = reply["objects"][0]["url"].as_str().unwrap();
    let headers = json!({"content-length":"5"});
    assert_eq!(
        send_to(&app, "PUT", get, &headers, b"xxxxx".to_vec())
            .await
            .0,
        403
    );
    // Members only; sessions only (but on the URLs).
    assert_eq!(
        post(&app, &download_path(vault), outsider, json!({"keys":[key]}))
            .await
            .0,
        404
    );
    assert_eq!(
        post(&app, &download_path(vault), "bad", json!({"keys":[key]}))
            .await
            .0,
        401
    );

    // A grant run out: refused. Its reservation, and what landed for an
    // upload never completed, go back when the sweeper comes by.
    let mut brief = state.clone();
    brief.transfer = objects::Transfer {
        grant: Duration::from_secs(1),
        ..brief.transfer
    };
    let quick = router(brief.clone());
    let wanted = json!({"objects":[{"key":pack('3'),"size":"3"},{"key":pack('4'),"size":"4"}]});
    let (status, reply) = post(&quick, &prepare_path(vault), token, wanted).await;
    assert_eq!(status, 200);
    let (late, left) = (&reply["objects"][0], &reply["objects"][1]);
    let left_id: Uuid = left["uploadId"].as_str().unwrap().parse().unwrap();
    let (status, _) = send_to(
        &quick,
        "PUT",
        left["url"].as_str().unwrap(),
        &left["headers"],
        b"left".to_vec(),
    )
    .await;
    assert!((200..300).contains(&status));
    assert_eq!(
        state.storage.landed(left_id).await.unwrap().map(|l| l.size),
        Some(4)
    );
    assert_eq!(usage(&app, token).await, (used + 5, reserved + 7));
    // A presigned URL's deadline is whole seconds from a whole second:
    // up to one more than asked for.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let (status, _) = send_to(
        &quick,
        "PUT",
        late["url"].as_str().unwrap(),
        &late["headers"],
        b"abc".to_vec(),
    )
    .await;
    assert_eq!(status, 403);
    // Reservations outlive their grants by as long again.
    tokio::time::sleep(Duration::from_millis(200)).await;
    objects::sweep(&brief).await;
    assert_eq!(usage(&app, token).await, (used + 5, reserved));
    assert_eq!(state.storage.landed(left_id).await.unwrap(), None);
    let done = json!({"uploads":[{"key":pack('4'),"uploadId":left_id}]});
    let (_, reply) = post(&app, &complete_path(vault), token, done).await;
    assert_eq!(reply["uploads"][0]["error"], 404);
    assert_eq!(fetch(&app, vault, token, &pack('4')).await.0, 404);
}

/// Requests a device can't make: too many, the same key twice, a bad
/// key or size, too large, unknown fields. Answered before the database.
pub(super) async fn malformed(app: &Router, vault: &str, token: &str) {
    let key = |n: usize| format!("objects/ab/{n:062x}");
    let prepare = prepare_path(vault);
    let item = |k: String, size: &str| json!({"key":k,"size":size});
    let many: Vec<Value> = (0..513).map(|n| item(key(n), "1")).collect();
    for body in [
        json!({"objects":[]}),
        json!({"objects": many}),
        json!({"objects":[item(key(1), "1"), item(key(1), "1")]}),
        json!({"objects":[item("objects/ab/cd".into(), "1")]}),
        json!({"objects":[item("../outside".into(), "1")]}),
        json!({"objects":[item(key(1), "0")]}),
        json!({"objects":[item(key(1), "+1")]}),
        json!({"objects":[item(key(1), "")]}),
    ] {
        assert_eq!(post(app, &prepare, token, body).await.0, 400);
    }
    let big = json!({"objects":[item(key(1), &((8 << 20) + 1).to_string())]});
    assert_eq!(post(app, &prepare, token, big).await.0, 413);
    let numeric = json!({"objects":[{"key":key(1),"size":1}]});
    assert_eq!(post(app, &prepare, token, numeric).await.0, 422);
    let extra = json!({"objects":[{"key":key(1),"size":"1","path":"x"}]});
    assert_eq!(post(app, &prepare, token, extra).await.0, 422);
    let dup = json!({"uploads":[{"key":key(1),"uploadId":Uuid::nil()},{"key":key(1),"uploadId":Uuid::nil()}]});
    assert_eq!(post(app, &complete_path(vault), token, dup).await.0, 400);
    let keys: Vec<String> = (0..513).map(key).collect();
    assert_eq!(
        post(app, &download_path(vault), token, json!({"keys": keys}))
            .await
            .0,
        400
    );
    assert_eq!(
        post(
            app,
            &download_path(vault),
            token,
            json!({"keys":["packs/1"]})
        )
        .await
        .0,
        400
    );
    // Larger than a batch's JSON: refused unread.
    let huge = json!({"keys":["x".repeat(objects::BATCH_BODY)]});
    assert_eq!(post(app, &download_path(vault), token, huge).await.0, 413);
    // The old routes are gone.
    let old = format!(
        "/v1/vaults/{vault}/objects/{}",
        URL_SAFE_NO_PAD.encode(key(1))
    );
    assert_eq!(call(app, &old, token, None).await.0, 404);
    // A blob URL needs a token this server signed.
    for path in ["/v1/blobs/nope", "/v1/blobs/AAAA"] {
        assert_eq!(call(app, path, "", None).await.0, 403);
    }
}

/// An S3 bucket's part: presigned GET and PUT (signature, deadline,
/// `If-None-Match: *`), and the server's own HEAD and DELETE, signed in
/// its header. Its objects, by name. Requests carrying a session on a
/// presigned URL fail the test. `versioned`: as a bucket with versioning
/// on (Aliyun OSS then ignores its no-overwrite header): every PUT is a
/// new version, a DELETE hides the name, and a GET may name a version.
pub(super) async fn s3_double(
    versioned: bool,
) -> (
    u16,
    tokio::task::JoinHandle<()>,
    Arc<Mutex<HashMap<String, Bytes>>>,
) {
    let blobs = Arc::new(Mutex::new(HashMap::<String, Bytes>::new()));
    let versions = Arc::new(Mutex::new(HashMap::<String, Vec<Bytes>>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let host = format!("127.0.0.1:{port}");
    let store = blobs.clone();
    let endpoint = move |RoutePath(name): RoutePath<String>,
                         method: Method,
                         uri: Uri,
                         headers: HeaderMap,
                         data: Bytes| {
        let (blobs, versions, host) = (store.clone(), versions.clone(), host.clone());
        async move {
            let status = |s: u16| axum::http::StatusCode::from_u16(s).unwrap();
            let none = HeaderMap::new;
            let tagged = |version: usize| {
                let mut out = HeaderMap::new();
                out.insert("x-amz-version-id", format!("v{version}").parse().unwrap());
                out
            };
            let query = uri.query().unwrap_or_default();
            let presigned = query.contains("X-Amz-Signature=");
            if presigned {
                assert!(
                    headers.get("authorization").is_none(),
                    "a session went to a grant"
                );
                if !storage::presigned_valid(
                    method.as_str(),
                    &host,
                    uri.path(),
                    query,
                    &headers,
                    "test-secret",
                    SystemTime::now(),
                ) {
                    return (
                        status(403),
                        none(),
                        Bytes::from_static(b"<Code>AccessDenied</Code>"),
                    );
                }
            } else {
                assert!(
                    headers["authorization"]
                        .to_str()
                        .unwrap()
                        .starts_with("AWS4-HMAC-SHA256 Credential=test-id/")
                );
            }
            let pinned = query
                .split('&')
                .find_map(|p| p.strip_prefix("versionId=v")?.parse::<usize>().ok());
            assert!(
                versioned || pinned.is_none(),
                "a version of an unversioned bucket"
            );
            let mut blobs = blobs.lock().unwrap();
            let mut versions = versions.lock().unwrap();
            let kept = versions.entry(name.clone()).or_default();
            match method {
                Method::PUT if presigned => {
                    let guarded = headers.get("if-none-match").is_some_and(|v| v == "*");
                    if !versioned && guarded && blobs.contains_key(&name) {
                        return (status(412), none(), Bytes::new());
                    }
                    blobs.insert(name, data.clone());
                    kept.push(data);
                    let out = if versioned {
                        tagged(kept.len())
                    } else {
                        none()
                    };
                    (status(200), out, Bytes::new())
                }
                Method::GET if presigned => match pinned {
                    Some(n) => match kept.get(n.wrapping_sub(1)) {
                        Some(data) => (status(200), none(), data.clone()),
                        None => (status(404), none(), Bytes::new()),
                    },
                    None => match blobs.get(&name) {
                        Some(data) => (status(200), none(), data.clone()),
                        None => (status(404), none(), Bytes::new()),
                    },
                },
                // The length only: axum leaves the body out of a HEAD.
                Method::HEAD => match blobs.get(&name) {
                    Some(data) => {
                        let out = if versioned {
                            tagged(kept.len())
                        } else {
                            none()
                        };
                        (status(200), out, data.clone())
                    }
                    None => (status(404), none(), Bytes::new()),
                },
                // A versioned bucket keeps what it hides.
                Method::DELETE => {
                    blobs.remove(&name);
                    if !versioned {
                        kept.clear();
                    }
                    (status(204), none(), Bytes::new())
                }
                _ => (status(405), none(), Bytes::new()),
            }
        }
    };
    let mock = Router::new().route("/atomd-test/atomd/{name}", axum::routing::any(endpoint));
    let task = tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
    (port, task, blobs)
}

pub(super) fn s3_storage(port: u16) -> storage::Storage {
    storage::Storage::s3_unchecked(storage::S3Config {
        endpoint: format!("http://127.0.0.1:{port}"),
        public_endpoint: String::new(),
        bucket: "atomd-test".into(),
        region: String::new(),
        prefix: "atomd".into(),
        access_key: "test-id".into(),
        secret_key: "test-secret".into(),
        path_style: false,
        no_overwrite: None,
    })
}

/// No `/v1/blobs` when the files are in a bucket.
pub(super) async fn no_blobs_on_s3(app: &Router) {
    assert_eq!(call(app, "/v1/blobs/AAAA", "", None).await.0, 404);
}
