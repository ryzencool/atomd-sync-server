//! The daily download limits, on both databases.
use super::{read_keys::make, sqlite::sign_in, *};
use crate::{
    limits::{Limit, Limits, clean},
    read_keys::Reader,
};

#[tokio::test]
async fn sqlite_download_limits() {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).unwrap();
    let dir = env::temp_dir().join(format!("atomd-limits-{}", hex::encode(bytes)));
    let url = format!("sqlite://{}", dir.join("sync.db").display());
    let db = Db::Lite(db::open_sqlite(&url).await.unwrap());
    migrate::run(&db).await.unwrap();
    let files = dir.join("files");
    std::fs::create_dir_all(&files).unwrap();
    scenario(db, &files).await;
    std::fs::remove_dir_all(&dir).unwrap();
}

fn object(n: u32) -> String {
    format!("packs/{n:032x}")
}

/// Asks for the URLs of `keys`: the status, and the `Retry-After`.
async fn ask(app: &Router, vault: &str, token: &str, keys: &[u32]) -> (u16, Option<u64>) {
    let keys: Vec<String> = keys.iter().map(|n| object(*n)).collect();
    let req = Request::builder()
        .method("POST")
        .uri(format!("/v1/vaults/{vault}/objects/download"))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(json!({ "keys": keys }).to_string()))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    let wait = response
        .headers()
        .get("retry-after")
        .map(|v| v.to_str().unwrap().parse().unwrap());
    (response.status().as_u16(), wait)
}

async fn run(db: &Db, statement: db::Query) {
    statement.execute(db).await.unwrap();
}

/// Today becomes yesterday.
async fn next_day(db: &Db) {
    // Those of the day before make room.
    run(
        db,
        sql!(
            "UPDATE download_days SET day=day-1000
            WHERE day<(SELECT max(day) FROM download_days)"
        ),
    )
    .await;
    run(db, sql!("UPDATE download_days SET day=day-1")).await;
}

/// The minute between two looks at what is stored goes by.
async fn next_minute(db: &Db) {
    run(
        db,
        sql!(
            "UPDATE download_days SET measured_at=clock_timestamp()-interval '61 minutes'
            WHERE measured_at IS NOT NULL"
        ),
    )
    .await;
}

pub(super) async fn scenario(db: Db, root: &Path) {
    let server = |limits| {
        router(App {
            events: events::Hub::default(),
            push: None,
            db: db.clone(),
            storage: storage::Storage::disk(root.to_owned()),
            transfer: objects::Transfer {
                limits,
                ..objects::Transfer::DEFAULT
            },
            auth: Arc::new(auth::Auth::codes(auth::Codes {
                quota: Some(100_000),
            })),
        })
    };
    let limit = |floor, times| Some(Limit { floor, times });
    let off = server(Limits::default());
    let mut tokens = Vec::new();
    for _ in 0..2 {
        let code = auth::new_code(&db, None, None, 60).await.unwrap();
        tokens.push(sign_in(&off, &code).await.0);
    }
    let [owner, guest] = <[String; 2]>::try_from(tokens).unwrap();
    let parse = |body: Vec<u8>| serde_json::from_slice::<Value>(&body).unwrap();
    let made = call(&off, "/v1/session/codes", &owner, Some(json!({}))).await;
    let (phone, _) = sign_in(&off, parse(made.1)["code"].as_str().unwrap()).await;
    let mut vaults = Vec::new();
    for sync_id in ["1a", "1b"] {
        let new = payload(&sync_id.repeat(16));
        let (status, body) = call(&off, "/v1/vaults", &owner, Some(new)).await;
        assert_eq!(status, 201);
        vaults.push(parse(body)["id"].as_str().unwrap().to_owned());
    }
    let (vault, other) = (vaults[0].as_str(), vaults[1].as_str());
    for (vault, n, size) in [(vault, 1, 30), (vault, 2, 10), (other, 1, 30)] {
        let stored = transfer::store(&off, vault, &owner, &object(n), vec![1; size]).await;
        assert_eq!(stored, 201);
    }
    let (_, key) = make(&off, vault, &owner, "one").await;
    let (_, key2) = make(&off, vault, &phone, "two").await;
    let (_, other_key) = make(&off, other, &owner, "other").await;
    let rows = async || -> i64 {
        sql!("SELECT count(*) FROM download_days")
            .scalar(&db)
            .await
            .unwrap()
    };
    let ok = (200, None);
    let full = (429, None);

    // Not set: nothing is counted.
    for token in [&owner, &key] {
        assert_eq!(ask(&off, vault, token, &[1, 2]).await, ok);
    }
    assert_eq!(rows().await, 0);

    // The account stores 70 bytes, the vault 40: the floors are more.
    let app = server(Limits {
        devices: limit(150, 2),
        keys: limit(60, 1),
    });
    // Under it, by both devices and in both vaults; then at it.
    assert_eq!(ask(&app, vault, &owner, &[1, 2, 9]).await, ok);
    assert_eq!(ask(&app, vault, &phone, &[1, 2]).await, ok);
    assert_eq!(ask(&app, other, &phone, &[1]).await, ok);
    assert_eq!(ask(&app, vault, &owner, &[1]).await, ok);
    assert_eq!(ask(&app, vault, &owner, &[2]).await, ok, "140 of 150");
    for token in [&owner, &phone] {
        assert_eq!(ask(&app, vault, token, &[2]).await, full, "at 150");
        assert_eq!(ask(&app, other, token, &[1]).await, full);
    }
    // What isn't there is never refused, so new files still go up.
    assert_eq!(ask(&app, vault, &owner, &[9]).await, ok);
    assert_eq!(
        transfer::store(&app, vault, &owner, &object(3), vec![1; 30]).await,
        201
    );

    // The vault's keys have a day of their own, together; so has another's.
    assert_eq!(ask(&app, vault, &key, &[1]).await, ok);
    assert_eq!(ask(&app, vault, &key2, &[1]).await, ok);
    // 60 used, but 70 are stored by now.
    assert_eq!(ask(&app, vault, &key, &[2]).await, ok);
    for key in [&key, &key2] {
        let (status, wait) = ask(&app, vault, key, &[2]).await;
        assert_eq!(status, 429);
        assert!((1..=86_400).contains(&wait.unwrap()), "{wait:?}");
    }
    assert_eq!(ask(&app, other, &other_key, &[1]).await, ok);

    // More stored raises it: 100 bytes, looked at once a minute.
    assert_eq!(ask(&app, vault, &owner, &[1]).await, full);
    next_minute(&db).await;
    assert_eq!(ask(&app, vault, &owner, &[1]).await, ok, "150 of 200");
    // The last batch may go past it; nothing after.
    assert_eq!(ask(&app, vault, &owner, &[1, 2]).await, ok, "180 of 200");
    assert_eq!(ask(&app, vault, &owner, &[2]).await, full, "220 of 200");
    next_minute(&db).await;
    assert_eq!(ask(&app, vault, &owner, &[2]).await, full);

    // A new day, for both; now the keys use theirs up, the devices don't.
    next_day(&db).await;
    for n in 0..3 {
        assert_eq!(ask(&app, vault, &key, &[1]).await, ok, "{n}");
    }
    assert_eq!(ask(&app, vault, &key, &[1]).await.0, 429);
    assert_eq!(ask(&app, vault, &owner, &[1]).await, ok);

    // One alone set limits that one alone.
    let keys_only = server(Limits {
        devices: None,
        keys: limit(60, 1),
    });
    for _ in 0..10 {
        assert_eq!(ask(&keys_only, vault, &owner, &[1]).await, ok);
    }
    assert_eq!(ask(&keys_only, vault, &key, &[1]).await.0, 429);

    // Another account in the vault: its own day, by what it can read.
    let id = async |token: &str| -> Uuid {
        let me = parse(call(&app, "/v1/session", token, None).await.1);
        me["accountId"].as_str().unwrap().parse().unwrap()
    };
    let (owner_id, guest_id) = (id(&owner).await, id(&guest).await);
    let vault_id: Uuid = vault.parse().unwrap();
    sql!("INSERT INTO vault_members(vault_id,account_id,role) VALUES ($1,$2,'viewer')")
        .bind(vault_id)
        .bind(guest_id)
        .execute(&db)
        .await
        .unwrap();
    let used = async |of: Uuid| -> i64 {
        sql!("SELECT bytes FROM download_days WHERE owner=$1 ORDER BY day DESC LIMIT 1")
            .bind(of)
            .scalar(&db)
            .await
            .unwrap()
    };
    let before = used(owner_id).await;
    let small = server(Limits {
        devices: limit(1, 1),
        keys: None,
    });
    for n in 0..4 {
        assert_eq!(ask(&small, vault, &guest, &[1]).await, ok, "{n}");
    }
    assert_eq!(ask(&small, vault, &guest, &[1]).await, full, "120 of 100");
    assert_eq!((used(guest_id).await, used(owner_id).await), (120, before));

    // Many at once: as many as fit, whatever their order.
    next_day(&db).await;
    let asked = (0..40).map(|n| {
        let token = if n % 2 == 0 { &owner } else { &phone };
        ask(&app, vault, token, &[1])
    });
    let answers = futures_util::future::join_all(asked).await;
    // 30 each, 200 a day: the seventh goes past it.
    assert_eq!(answers.iter().filter(|a| **a == ok).count(), 7);
    assert_eq!(answers.iter().filter(|a| **a == full).count(), 33);
    assert_eq!(used(owner_id).await, 210);

    // Said in the log once a day, with the ID alone.
    let limits = Limits {
        devices: None,
        keys: limit(5, 0),
    };
    let fresh = Uuid::from_u128(7);
    let mut said = Vec::new();
    for _ in 0..4 {
        let mut tx = db.begin().await.unwrap();
        let key = Reader::Key([0; 32]);
        let used_up = limits.count(&mut tx, &key, owner_id, fresh, 5).await;
        tx.commit().await.unwrap();
        said.push(used_up.unwrap().map(|u| u.log));
    }
    let line = format!("downloads: read keys of vault {fresh}: today's limit met (5 bytes)");
    assert_eq!(said, [None, Some(Some(line)), Some(None), Some(None)]);

    // Old days go; today and yesterday stay.
    let all = rows().await;
    let old: i64 = sql!("SELECT count(*) FROM download_days WHERE day<20000")
        .scalar(&db)
        .await
        .unwrap();
    assert!(old > 0);
    assert_eq!(clean(&db).await.unwrap(), old as u64);
    assert_eq!(rows().await, all - old);
    assert_eq!(ask(&app, vault, &owner, &[1]).await, full);
}
