//! The schema, brought up to date at start (and by `atomd-sync-server
//! migrate`). Each migration and its record commit together; concurrent
//! starts wait on one lock. A database holding other tables is refused:
//! the server only ever owns a database (or schema) of its own. Each
//! database has its own list: SQLite's began at PostgreSQL's fifth.
use crate::db::Db;
use sqlx::{Connection, PgConnection, PgPool, SqlitePool};

type Error = Box<dyn std::error::Error>;

const POSTGRES: &[(i32, &str)] = &[
    (1, include_str!("../migrations/postgres/0001_core.sql")),
    (
        2,
        include_str!("../migrations/postgres/0002_head_epoch.sql"),
    ),
    (3, include_str!("../migrations/postgres/0003_sessions.sql")),
    (4, include_str!("../migrations/postgres/0004_pairings.sql")),
    (
        5,
        include_str!("../migrations/postgres/0005_self_hosting.sql"),
    ),
    (
        6,
        include_str!("../migrations/postgres/0006_code_vault.sql"),
    ),
    (7, include_str!("../migrations/postgres/0007_push.sql")),
    (
        8,
        include_str!("../migrations/postgres/0008_object_versions.sql"),
    ),
    (9, include_str!("../migrations/postgres/0009_billing.sql")),
    (
        10,
        include_str!("../migrations/postgres/0010_billing_periods.sql"),
    ),
    (
        11,
        include_str!("../migrations/postgres/0011_removed_devices.sql"),
    ),
    (
        12,
        include_str!("../migrations/postgres/0012_account_deletion.sql"),
    ),
    (
        13,
        include_str!("../migrations/postgres/0013_refresh_again.sql"),
    ),
    (
        14,
        include_str!("../migrations/postgres/0014_read_keys.sql"),
    ),
    (
        15,
        include_str!("../migrations/postgres/0015_download_days.sql"),
    ),
];

const SQLITE: &[(i32, &str)] = &[
    (1, include_str!("../migrations/sqlite/0001_schema.sql")),
    (2, include_str!("../migrations/sqlite/0002_push.sql")),
    (
        3,
        include_str!("../migrations/sqlite/0003_object_versions.sql"),
    ),
    (4, include_str!("../migrations/sqlite/0004_billing.sql")),
    (
        5,
        include_str!("../migrations/sqlite/0005_billing_periods.sql"),
    ),
    (
        6,
        include_str!("../migrations/sqlite/0006_removed_devices.sql"),
    ),
    (
        7,
        include_str!("../migrations/sqlite/0007_account_deletion.sql"),
    ),
    (
        8,
        include_str!("../migrations/sqlite/0008_refresh_again.sql"),
    ),
    (9, include_str!("../migrations/sqlite/0009_read_keys.sql")),
    (
        10,
        include_str!("../migrations/sqlite/0010_download_days.sql"),
    ),
];

/// Any number fits in a lock key: "atomd" in ASCII.
const LOCK: i64 = 0x0061_746f_6d64;

/// Applies the migrations this database lacks: how many.
pub async fn run(db: &Db) -> Result<usize, Error> {
    match db {
        Db::Pg(db) => postgres(db).await,
        Db::Lite(db) => sqlite(db).await,
    }
}

async fn postgres(db: &PgPool) -> Result<usize, Error> {
    let mut conn = db.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK)
        .execute(&mut *tx)
        .await?;
    let ours: bool = sqlx::query_scalar("SELECT to_regclass('schema_migrations') IS NOT NULL")
        .fetch_one(&mut *tx)
        .await?;
    if !ours {
        refuse_foreign(&mut tx).await?;
        sqlx::query(
            "CREATE TABLE schema_migrations (
                version integer PRIMARY KEY,
                applied_at timestamptz NOT NULL DEFAULT now())",
        )
        .execute(&mut *tx)
        .await?;
    }
    let applied: Vec<i32> = sqlx::query_scalar("SELECT version FROM schema_migrations")
        .fetch_all(&mut *tx)
        .await?;
    not_newer(&applied, POSTGRES)?;
    let mut count = 0;
    for (version, sql) in POSTGRES {
        if applied.contains(version) {
            continue;
        }
        sqlx::raw_sql(sql).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO schema_migrations(version) VALUES ($1)")
            .bind(version)
            .execute(&mut *tx)
            .await?;
        count += 1;
    }
    tx.commit().await?;
    Ok(count)
}

/// The SQLite file's: the write lock taken first, so another process on
/// the same file waits for it.
async fn sqlite(db: &SqlitePool) -> Result<usize, Error> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let ours: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type='table' AND name='schema_migrations')",
    )
    .fetch_one(&mut *tx)
    .await?;
    if !ours {
        let tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_one(&mut *tx)
        .await?;
        if tables > 0 {
            return Err(FOREIGN.into());
        }
        sqlx::query(
            "CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER))
            ) STRICT",
        )
        .execute(&mut *tx)
        .await?;
    }
    let applied: Vec<i32> = sqlx::query_scalar("SELECT version FROM schema_migrations")
        .fetch_all(&mut *tx)
        .await?;
    not_newer(&applied, SQLITE)?;
    let mut count = 0;
    for (version, sql) in SQLITE {
        if applied.contains(version) {
            continue;
        }
        sqlx::raw_sql(sql).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO schema_migrations(version) VALUES ($1)")
            .bind(version)
            .execute(&mut *tx)
            .await?;
        count += 1;
    }
    tx.commit().await?;
    Ok(count)
}

/// A database a newer server brought further than this one knows.
fn not_newer(applied: &[i32], known: &[(i32, &str)]) -> Result<(), Error> {
    let latest = known.last().map(|(v, _)| *v).unwrap_or(0);
    match applied.iter().max().filter(|v| **v > latest) {
        Some(newer) => Err(format!(
            "the database is at migration {newer}, newer than this server knows ({latest}): \
             run the newer server"
        )
        .into()),
        None => Ok(()),
    }
}

const FOREIGN: &str =
    "this database already holds other tables; give atomd-sync-server an empty database of its own";

/// Tables of something else where ours would go: never touched.
async fn refuse_foreign(conn: &mut PgConnection) -> Result<(), Error> {
    let tables: i64 =
        sqlx::query_scalar("SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()")
            .fetch_one(&mut *conn)
            .await?;
    if tables > 0 {
        return Err(FOREIGN.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn versions_ascend_and_carry_no_transaction_of_their_own() {
        for list in [super::POSTGRES, super::SQLITE] {
            let versions: Vec<i32> = list.iter().map(|(v, _)| *v).collect();
            assert_eq!(versions, (1..=versions.len() as i32).collect::<Vec<_>>());
        }
        for (version, sql) in super::POSTGRES.iter().chain(super::SQLITE) {
            for line in sql.lines() {
                let line = line.trim().to_ascii_uppercase();
                assert!(
                    !matches!(line.as_str(), "BEGIN;" | "COMMIT;" | "ROLLBACK;"),
                    "migration {version} manages its own transaction"
                );
            }
        }
    }
}
