//! How much may be downloaded in a day: off unless set
//! (`ATOMD_DEVICE_DOWNLOADS`, `ATOMD_KEY_DOWNLOADS`), for a service that
//! pays for its traffic.
//!
//! What counts is what `download` gives URLs for, used or not. Two
//! budgets, so that a leaked read key never stops the user's own devices:
//! an account's devices share one, a vault's read keys another. A device's
//! download is its own account's, whoever owns the vault: no member can
//! use up another's day.
//!
//! Each is the larger of a floor and a multiple of what is stored. The
//! floor alone decides nearly every request, in the one statement that
//! counts it; what is stored is looked at only past that, once a minute
//! at most. A batch is served whole while anything is left of the day, so
//! the last one may go past the limit, and only the last.
//!
//! A day is a UTC one: it ends at 8 in the morning in China.
use crate::{
    Result,
    db::{Db, Tx, sql},
    read_keys::Reader,
    unavailable,
};
use std::time::{Duration, SystemTime};
use uuid::Uuid;

const DAY: u64 = 24 * 60 * 60;
/// How often old days are removed.
pub(super) const CLEAN_EVERY: Duration = Duration::from_secs(60 * 60);
/// `times` at most: with any size there is, the product fits.
pub(super) const MOST_TIMES: i64 = 1000;

/// Bytes a day: `floor`, or `times` what is stored when that is more.
#[derive(Clone, Copy)]
pub(super) struct Limit {
    pub floor: i64,
    pub times: i64,
}

/// `None`: no limit.
#[derive(Clone, Copy, Default)]
pub(super) struct Limits {
    pub devices: Option<Limit>,
    pub keys: Option<Limit>,
}

/// The day is used up. What to say after the transaction, which is to be
/// committed all the same.
pub(super) struct UsedUp {
    /// The line that says so, the first time that day.
    pub log: Option<String>,
    /// Seconds until the next day, for a `Retry-After`.
    pub wait: Option<u64>,
}

/// The day (since 1970, UTC), and the seconds left of it.
fn today(now: SystemTime) -> (i64, u64) {
    let secs = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    ((secs / DAY) as i64, DAY - secs % DAY)
}

impl Limits {
    pub fn any(self) -> bool {
        self.devices.is_some() || self.keys.is_some()
    }

    /// Counts `bytes` found for `reader`, which reads `vault` as `account`,
    /// or says that its day is used up. Nothing found counts nothing and is
    /// never refused: before a device uploads it asks what is there
    /// already, so one past its limit still sends its own changes.
    ///
    /// The last thing in `tx`: until it is committed the budget's other
    /// requests wait.
    pub async fn count(
        self,
        tx: &mut Tx,
        reader: &Reader,
        account: Uuid,
        vault: Uuid,
        bytes: i64,
    ) -> Result<Option<UsedUp>> {
        let (limit, owner, kind) = match reader {
            Reader::Device(_) => (self.devices, account, "devices"),
            Reader::Key(_) => (self.keys, vault, "keys"),
        };
        let Some(limit) = limit.filter(|_| bytes > 0) else {
            return Ok(None);
        };
        let (day, left) = today(SystemTime::now());
        if add(tx, limit, owner, kind, day, bytes).await? {
            return Ok(None);
        }
        // The row is locked now, by the attempt.
        let measure = sql!(
            "UPDATE download_days SET measured_at=clock_timestamp()
            WHERE owner=$1 AND reader=$2 AND day=$3
            AND (measured_at IS NULL OR measured_at<=clock_timestamp()-interval '1 minute')"
        )
        .bind(owner)
        .bind(kind)
        .bind(day)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?
            > 0;
        if measure {
            let stored = match reader {
                Reader::Device(_) => readable(tx, account).await?,
                Reader::Key(_) => size(tx, vault).await?,
            };
            sql!("UPDATE download_days SET stored=$4 WHERE owner=$1 AND reader=$2 AND day=$3")
                .bind(owner)
                .bind(kind)
                .bind(day)
                .bind(stored)
                .execute(&mut *tx)
                .await
                .map_err(unavailable)?;
            if add(tx, limit, owner, kind, day, bytes).await? {
                return Ok(None);
            }
        }
        let used: Option<i64> = sql!(
            "UPDATE download_days SET met_at=clock_timestamp()
            WHERE owner=$1 AND reader=$2 AND day=$3 AND met_at IS NULL RETURNING bytes"
        )
        .bind(owner)
        .bind(kind)
        .bind(day)
        .scalar_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        Ok(Some(UsedUp {
            log: used.map(|used| {
                let whose = match reader {
                    Reader::Device(_) => format!("devices of account {account}"),
                    Reader::Key(_) => format!("read keys of vault {vault}"),
                };
                format!("downloads: {whose}: today's limit met ({used} bytes)")
            }),
            // The apps (1.20.1 and before) wait a `Retry-After` out, up to
            // a minute, for each file in turn, and send nothing of their
            // own meanwhile. Told none, they end the round and come back.
            wait: matches!(reader, Reader::Key(_)).then_some(left),
        }))
    }
}

/// Adds to the day while something is left of it; whether it did.
async fn add(
    tx: &mut Tx,
    limit: Limit,
    owner: Uuid,
    kind: &str,
    day: i64,
    bytes: i64,
) -> Result<bool> {
    sql!(
        "INSERT INTO download_days(owner,reader,day,bytes) VALUES ($1,$2,$3,$4)
        ON CONFLICT (owner,reader,day) DO UPDATE SET bytes=download_days.bytes+excluded.bytes
        WHERE download_days.bytes<$5 OR download_days.bytes<download_days.stored*$6"
    )
    .bind(owner)
    .bind(kind)
    .bind(day)
    .bind(bytes)
    .bind(limit.floor)
    .bind(limit.times)
    .execute(tx)
    .await
    .map(|n| n > 0)
    .map_err(unavailable)
}

/// What is stored for the vaults `account` can read: its own, and those
/// of others it is a member of. A row for each who pays; no file is
/// looked at.
async fn readable(tx: &mut Tx, account: Uuid) -> Result<i64> {
    sql!(
        "SELECT CAST(coalesce(sum(used_bytes),0) AS bigint) FROM storage_accounts
        WHERE account_id IN (SELECT v.billing_account_id FROM vaults v
            JOIN vault_members m ON m.vault_id=v.id
            WHERE m.account_id=$1 AND m.revoked_at IS NULL AND v.deleted_at IS NULL)"
    )
    .bind(account)
    .scalar(tx)
    .await
    .map_err(unavailable)
}

/// What is stored in `vault`.
async fn size(tx: &mut Tx, vault: Uuid) -> Result<i64> {
    sql!(
        "SELECT CAST(coalesce(sum(size_bytes),0) AS bigint) FROM storage_objects
        WHERE vault_id=$1 AND status='ready'"
    )
    .bind(vault)
    .scalar(tx)
    .await
    .map_err(unavailable)
}

/// Removes the days before yesterday: another instance's clock may still
/// be in that one.
pub(super) async fn clean(db: &Db) -> sqlx::Result<u64> {
    sql!("DELETE FROM download_days WHERE day<$1")
        .bind(today(SystemTime::now()).0 - 1)
        .execute(db)
        .await
}

#[cfg(test)]
#[test]
fn a_day_ends_at_midnight_utc() {
    let at = |secs| today(SystemTime::UNIX_EPOCH + Duration::from_secs(secs));
    assert_eq!(at(0), (0, DAY));
    assert_eq!(at(DAY - 1), (0, 1));
    assert_eq!(at(DAY), (1, DAY));
    // 2026-12-29 07:59:50 in China.
    assert_eq!(at(1_798_502_390), (20815, 10));
}
