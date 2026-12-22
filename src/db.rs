//! The database: PostgreSQL, or one SQLite file.
//!
//! PostgreSQL serves the hosted service and a server run as several
//! instances; SQLite, a server of one's own in one process with nothing
//! else to run. A statement is written once, in PostgreSQL's SQL, and
//! [`sqlite`] respells the few constructs SQLite writes otherwise; one
//! with no common spelling gives both (`sql!(pg: .., sqlite: ..)`).
//!
//! SQLite is opened on one connection, so its transactions take turns:
//! PostgreSQL's row locks (`FOR UPDATE`, `FOR SHARE`) have nothing to do
//! there and are left out. Its times are milliseconds since 1970 in an
//! INTEGER column, where PostgreSQL keeps a `timestamptz`.
use sqlx::{
    Arguments, Decode, FromRow, PgConnection, PgPool, Postgres, Sqlite, SqliteConnection,
    SqlitePool, Transaction, Type,
    pool::PoolConnection,
    postgres::{PgArguments, PgRow},
    sqlite::{
        SqliteArguments, SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow,
        SqliteSynchronous,
    },
};
use std::{borrow::Cow, str::FromStr, sync::LazyLock, time::Duration};
use uuid::Uuid;

#[derive(Clone)]
pub(crate) enum Db {
    Pg(PgPool),
    Lite(SqlitePool),
}

/// The SQLite file `url` names (`sqlite:///srv/atomd/sync.db`), made if
/// missing. Its journal is written ahead and synced at every commit: a
/// sync acknowledged is kept through a power cut.
pub(crate) async fn open_sqlite(url: &str) -> Result<SqlitePool, Box<dyn std::error::Error>> {
    let options = SqliteConnectOptions::from_str(url)
        .map_err(|_| "ATOMD_DATABASE_URL is not a sqlite:// URL")?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    if let Some(dir) = options.get_filename().parent() {
        std::fs::create_dir_all(dir)?;
    }
    Ok(SqlitePoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await?)
}

impl Db {
    /// A transaction. SQLite's takes the write lock at once: another
    /// process on the file (`atomd-sync-server invite`) waits its turn
    /// instead of failing halfway.
    pub async fn begin(&self) -> sqlx::Result<Tx> {
        Ok(match self {
            Self::Pg(db) => Tx::Pg(db.begin().await?),
            Self::Lite(db) => Tx::Lite(db.begin_with("BEGIN IMMEDIATE").await?),
        })
    }
    pub async fn acquire(&self) -> sqlx::Result<Conn> {
        Ok(match self {
            Self::Pg(db) => Conn::Pg(db.acquire().await?),
            Self::Lite(db) => Conn::Lite(db.acquire().await?),
        })
    }
}

pub(crate) enum Tx {
    Pg(Transaction<'static, Postgres>),
    Lite(Transaction<'static, Sqlite>),
}
impl Tx {
    pub async fn commit(self) -> sqlx::Result<()> {
        match self {
            Self::Pg(tx) => tx.commit().await,
            Self::Lite(tx) => tx.commit().await,
        }
    }
    /// For a statement only PostgreSQL has (a notification, an advisory
    /// lock): SQLite's single connection needs none.
    pub fn pg(&mut self) -> Option<&mut PgConnection> {
        match self {
            Self::Pg(tx) => Some(&mut **tx),
            Self::Lite(_) => None,
        }
    }
}

pub(crate) enum Conn {
    Pg(PoolConnection<Postgres>),
    Lite(PoolConnection<Sqlite>),
}

/// Where a statement runs: a transaction, a connection, or the pool.
pub(crate) enum On<'a> {
    Pg(&'a mut PgConnection),
    PgPool(&'a PgPool),
    Lite(&'a mut SqliteConnection),
    LitePool(&'a SqlitePool),
}
impl<'a> From<&'a Db> for On<'a> {
    fn from(db: &'a Db) -> Self {
        match db {
            Db::Pg(db) => Self::PgPool(db),
            Db::Lite(db) => Self::LitePool(db),
        }
    }
}
impl<'a> From<&'a mut Tx> for On<'a> {
    fn from(tx: &'a mut Tx) -> Self {
        match tx {
            Tx::Pg(tx) => Self::Pg(tx),
            Tx::Lite(tx) => Self::Lite(tx),
        }
    }
}
impl<'a> From<&'a mut Conn> for On<'a> {
    fn from(conn: &'a mut Conn) -> Self {
        match conn {
            Conn::Pg(conn) => Self::Pg(conn),
            Conn::Lite(conn) => Self::Lite(conn),
        }
    }
}

/// A statement in both dialects, SQLite's respelled on first use.
pub(crate) struct Sql {
    pub pg: &'static str,
    pub lite: LazyLock<Cow<'static, str>>,
}

/// A statement: `sql!("…")` in PostgreSQL's SQL, respelled for SQLite;
/// `sql!(pg: "…", sqlite: "…")` where the two have no common spelling.
macro_rules! sql {
    (pg: $pg:expr, sqlite: $lite:expr $(,)?) => {{
        static SQL: $crate::db::Sql = $crate::db::Sql {
            pg: $pg,
            lite: std::sync::LazyLock::new(|| std::borrow::Cow::Borrowed($lite)),
        };
        $crate::db::Query::new(&SQL)
    }};
    ($pg:expr $(,)?) => {{
        static SQL: $crate::db::Sql = $crate::db::Sql {
            pg: $pg,
            lite: std::sync::LazyLock::new(|| std::borrow::Cow::Owned($crate::db::sqlite($pg))),
        };
        $crate::db::Query::new(&SQL)
    }};
}
pub(crate) use sql;

/// A value bound to a statement.
pub(crate) enum Arg {
    Uuid(Option<Uuid>),
    I64(Option<i64>),
    I32(Option<i32>),
    Bytes(Option<Vec<u8>>),
    Text(Option<String>),
}
macro_rules! args {
    ($($t:ty => |$v:ident| $e:expr;)*) => {$(
        impl From<$t> for Arg {
            fn from($v: $t) -> Self {
                $e
            }
        }
    )*};
}
args! {
    Uuid => |v| Arg::Uuid(Some(v));
    Option<Uuid> => |v| Arg::Uuid(v);
    i64 => |v| Arg::I64(Some(v));
    Option<i64> => |v| Arg::I64(v);
    i32 => |v| Arg::I32(Some(v));
    &[u8] => |v| Arg::Bytes(Some(v.to_vec()));
    Vec<u8> => |v| Arg::Bytes(Some(v));
    &str => |v| Arg::Text(Some(v.to_owned()));
    String => |v| Arg::Text(Some(v));
    Option<String> => |v| Arg::Text(v);
    &String => |v| Arg::Text(Some(v.clone()));
}

fn pg_args(args: Vec<Arg>) -> sqlx::Result<PgArguments> {
    let mut out = PgArguments::default();
    for arg in args {
        match arg {
            Arg::Uuid(v) => out.add(v),
            Arg::I64(v) => out.add(v),
            Arg::I32(v) => out.add(v),
            Arg::Bytes(v) => out.add(v),
            Arg::Text(v) => out.add(v),
        }
        .map_err(sqlx::Error::Encode)?;
    }
    Ok(out)
}

fn lite_args(args: Vec<Arg>) -> sqlx::Result<SqliteArguments<'static>> {
    let mut out = SqliteArguments::default();
    for arg in args {
        match arg {
            Arg::Uuid(v) => out.add(v),
            Arg::I64(v) => out.add(v),
            Arg::I32(v) => out.add(v),
            Arg::Bytes(v) => out.add(v),
            Arg::Text(v) => out.add(v),
        }
        .map_err(sqlx::Error::Encode)?;
    }
    Ok(out)
}

/// A row either database reads into the same tuple.
pub(crate) trait Row:
    Send + Unpin + for<'r> FromRow<'r, PgRow> + for<'r> FromRow<'r, SqliteRow>
{
}
impl<T: Send + Unpin + for<'r> FromRow<'r, PgRow> + for<'r> FromRow<'r, SqliteRow>> Row for T {}

/// A single column either database reads into the same type.
pub(crate) trait Value:
    Send
    + Unpin
    + for<'r> Decode<'r, Postgres>
    + Type<Postgres>
    + for<'r> Decode<'r, Sqlite>
    + Type<Sqlite>
{
}
impl<
    T: Send
        + Unpin
        + for<'r> Decode<'r, Postgres>
        + Type<Postgres>
        + for<'r> Decode<'r, Sqlite>
        + Type<Sqlite>,
> Value for T
{
}

pub(crate) struct Query {
    sql: &'static Sql,
    args: Vec<Arg>,
}

/// Runs `$build(sql, args).$run(executor)` on whichever database `$on` is.
macro_rules! dispatch {
    ($q:ident, $on:ident, $build:ident, $run:ident) => {
        match $on.into() {
            On::Pg(c) => sqlx::$build($q.sql.pg, pg_args($q.args)?).$run(c).await,
            On::PgPool(p) => sqlx::$build($q.sql.pg, pg_args($q.args)?).$run(p).await,
            On::Lite(c) => {
                sqlx::$build(&$q.sql.lite, lite_args($q.args)?)
                    .$run(c)
                    .await
            }
            On::LitePool(p) => {
                sqlx::$build(&$q.sql.lite, lite_args($q.args)?)
                    .$run(p)
                    .await
            }
        }
    };
}

impl Query {
    pub fn new(sql: &'static Sql) -> Self {
        Self {
            sql,
            args: Vec::new(),
        }
    }
    pub fn bind(mut self, value: impl Into<Arg>) -> Self {
        self.args.push(value.into());
        self
    }
    /// How many rows it changed.
    pub async fn execute<'a>(self, on: impl Into<On<'a>>) -> sqlx::Result<u64> {
        Ok(match on.into() {
            On::Pg(c) => sqlx::query_with(self.sql.pg, pg_args(self.args)?)
                .execute(c)
                .await?
                .rows_affected(),
            On::PgPool(p) => sqlx::query_with(self.sql.pg, pg_args(self.args)?)
                .execute(p)
                .await?
                .rows_affected(),
            On::Lite(c) => sqlx::query_with(&self.sql.lite, lite_args(self.args)?)
                .execute(c)
                .await?
                .rows_affected(),
            On::LitePool(p) => sqlx::query_with(&self.sql.lite, lite_args(self.args)?)
                .execute(p)
                .await?
                .rows_affected(),
        })
    }
    pub async fn fetch_one<'a, T: Row>(self, on: impl Into<On<'a>>) -> sqlx::Result<T> {
        dispatch!(self, on, query_as_with, fetch_one)
    }
    pub async fn fetch_optional<'a, T: Row>(
        self,
        on: impl Into<On<'a>>,
    ) -> sqlx::Result<Option<T>> {
        dispatch!(self, on, query_as_with, fetch_optional)
    }
    pub async fn fetch_all<'a, T: Row>(self, on: impl Into<On<'a>>) -> sqlx::Result<Vec<T>> {
        dispatch!(self, on, query_as_with, fetch_all)
    }
    pub async fn scalar<'a, T: Value>(self, on: impl Into<On<'a>>) -> sqlx::Result<T> {
        dispatch!(self, on, query_scalar_with, fetch_one)
    }
    pub async fn scalar_optional<'a, T: Value>(
        self,
        on: impl Into<On<'a>>,
    ) -> sqlx::Result<Option<T>> {
        dispatch!(self, on, query_scalar_with, fetch_optional)
    }
    pub async fn scalars<'a, T: Value>(self, on: impl Into<On<'a>>) -> sqlx::Result<Vec<T>> {
        dispatch!(self, on, query_scalar_with, fetch_all)
    }
}

/// Now, in SQLite's milliseconds.
const NOW: &str = "CAST(unixepoch('subsec')*1000 AS INTEGER)";

/// A statement of PostgreSQL respelled for SQLite. It knows the
/// constructs this server's statements use, and refuses (panics on)
/// any other: a test that runs the statement finds it.
pub(crate) fn sqlite(pg: &str) -> String {
    let mut s = pg.to_owned();
    // A row lock is a statement's last clause; one connection needs none.
    if let Some(at) = ["FOR SHARE", "FOR UPDATE", "FOR NO KEY UPDATE"]
        .iter()
        .filter_map(|lock| s.find(lock))
        .min()
    {
        assert!(
            !s[at..].contains(['(', ')', '\'', '$']),
            "a row lock ends the statement: {pg}"
        );
        s.truncate(at);
    }
    s = calls::<1>(&s, "floor(", &|[inner], rest| {
        // floor(extract(epoch FROM x)*1000)::bigint: x is in milliseconds.
        let x = inner
            .strip_prefix("extract(epoch FROM ")
            .unwrap_or_else(|| panic!("floor() of an epoch only: {pg}"));
        let rest = rest
            .strip_prefix("::bigint")
            .unwrap_or_else(|| panic!("an epoch as bigint: {pg}"));
        let expr = if let Some(x) = x.strip_suffix(")*1000") {
            format!("({x})")
        } else if let Some(x) = x.strip_suffix(')') {
            format!("(({x})/1000)")
        } else {
            panic!("epoch seconds or milliseconds: {pg}")
        };
        (expr, rest.to_owned())
    });
    s = calls::<2>(&s, "encode(", &|[x, format], rest| {
        assert_eq!(format, "'hex'", "{pg}");
        (format!("lower(hex({x}))"), rest.to_owned())
    });
    s = calls::<2>(&s, "starts_with(", &|[text, prefix], rest| {
        let call = format!("substr({text},1,length({prefix}))={prefix}");
        (call, rest.to_owned())
    });
    s = calls::<1>(&s, "make_interval(", &|[minutes], rest| {
        let n = minutes
            .strip_prefix("mins => ")
            .unwrap_or_else(|| panic!("an interval in minutes: {pg}"));
        (format!("({n}*60000)"), rest.to_owned())
    });
    s = intervals(&s, pg);
    for (from, to) in [
        ("gen_random_uuid()::text", "lower(hex(randomblob(16)))"),
        ("clock_timestamp()", NOW),
        ("statement_timestamp()", NOW),
        ("now()", NOW),
        (" COLLATE \"C\"", ""),
        ("least(", "min("),
        ("bool_or(", "max("),
        ("SELECT FROM", "SELECT 1 FROM"),
    ] {
        s = s.replace(from, to);
    }
    for left in [
        "::",
        "interval",
        "_timestamp",
        "gen_random",
        "pg_",
        "extract(",
    ] {
        assert!(!s.contains(left), "no SQLite spelling of {left}: {pg}");
    }
    s
}

/// What a call becomes: from its arguments and the text after it, the
/// new call and what remains of that text.
type Respell<'a, const N: usize> = dyn Fn([&str; N], &str) -> (String, String) + 'a;

/// Replaces each call `name(a, b, …)` (a name of its own, its
/// arguments split at their own commas) by what `f` makes of its
/// arguments; `f` also gets the text after the call and gives back what
/// remains of it.
fn calls<const N: usize>(s: &str, name: &str, f: &Respell<'_, N>) -> String {
    let mut s = s.to_owned();
    let mut from = 0;
    while let Some(i) = find_call(&s[from..], name) {
        let at = from + i;
        let open = at + name.len();
        let (mut depth, mut close, mut cuts) = (1, None, vec![open]);
        for (i, c) in s[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                ',' if depth == 1 => cuts.push(open + i + 1),
                _ => {}
            }
        }
        let close = close.unwrap_or_else(|| panic!("unbalanced {name}…): {s}"));
        cuts.push(close + 1);
        let args: Vec<&str> = cuts.windows(2).map(|w| s[w[0]..w[1] - 1].trim()).collect();
        let args: [&str; N] = args
            .try_into()
            .unwrap_or_else(|_| panic!("{name}…) takes {N} arguments here: {s}"));
        let (call, after) = f(args, &s[close + 1..]);
        s = format!("{}{call}{after}", &s[..at]);
        from = at + call.len();
    }
    s
}

fn find_call(s: &str, name: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = s[from..].find(name) {
        let at = from + i;
        let ident = s[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if !ident {
            return Some(at);
        }
        from = at + name.len();
    }
    None
}

/// `interval '10 minutes'`: so many milliseconds.
fn intervals(s: &str, pg: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(at) = rest.find("interval '") {
        out.push_str(&rest[..at]);
        let body = &rest[at + "interval '".len()..];
        let end = body
            .find('\'')
            .unwrap_or_else(|| panic!("unclosed interval: {pg}"));
        let (n, unit) = body[..end]
            .split_once(' ')
            .unwrap_or_else(|| panic!("an interval of a number and a unit: {pg}"));
        let n: i64 = n.parse().unwrap_or_else(|_| panic!("interval {n}: {pg}"));
        let ms = match unit.trim_end_matches('s') {
            "second" => 1_000,
            "minute" | "min" => 60_000,
            "hour" => 3_600_000,
            "day" => 86_400_000,
            _ => panic!("interval unit {unit}: {pg}"),
        };
        out.push_str(&(n * ms).to_string());
        rest = &body[end + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::{NOW, sqlite};

    #[test]
    fn respells_for_sqlite() {
        assert_eq!(
            sqlite("SELECT 1 FROM t WHERE a=$1 AND b>clock_timestamp() FOR SHARE OF a,d"),
            format!("SELECT 1 FROM t WHERE a=$1 AND b>{NOW} ")
        );
        assert_eq!(
            sqlite(
                "SET x=least(y,statement_timestamp()+interval '1 hour') RETURNING floor(extract(epoch FROM y-clock_timestamp()))::bigint"
            ),
            format!("SET x=min(y,{NOW}+3600000) RETURNING ((y-{NOW})/1000)")
        );
        assert_eq!(
            sqlite("SELECT a, floor(extract(epoch FROM d.created_at)*1000)::bigint FROM d"),
            "SELECT a, (d.created_at) FROM d"
        );
        assert_eq!(
            sqlite("SELECT encode(v.id,'hex') AS id, encode(w,'hex') FROM v"),
            "SELECT lower(hex(v.id)) AS id, lower(hex(w)) FROM v"
        );
        assert_eq!(
            sqlite("WHERE starts_with(k,$2) AND k COLLATE \"C\">$3 ORDER BY k COLLATE \"C\""),
            "WHERE substr(k,1,length($2))=$2 AND k>$3 ORDER BY k"
        );
        assert_eq!(
            sqlite("VALUES (now() + make_interval(mins => $3), now() - interval '1 day')"),
            format!("VALUES ({NOW} + ($3*60000), {NOW} - 86400000)")
        );
        assert_eq!(
            sqlite("SELECT EXISTS (SELECT FROM a), coalesce(bool_or(x=$1),false)"),
            "SELECT EXISTS (SELECT 1 FROM a), coalesce(max(x=$1),false)"
        );
    }

    #[test]
    #[should_panic(expected = "no SQLite spelling")]
    fn refuses_what_it_cannot_respell() {
        sqlite("SELECT x::numeric FROM t");
    }
}
