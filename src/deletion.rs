//! An account deleted ("注销账号", in Dino ID, for this product):
//! everything it had goes, and the person may come back to a new one.
//!
//! The rows go in the transaction that applies the change
//! ([`crate::billing`], told by the hook or the feed): its sessions,
//! devices, push tokens, codes, read keys, counted downloads, pairings
//! and vaults. Its files may be many, so the same transaction only lists
//! their uploads in `removed_uploads`; [`clear`] removes the bytes in the background, some
//! at a time, and takes each off the list once its storage says it is
//! gone. A restart, or a bucket that cannot be reached, goes on later.
use crate::{
    App,
    db::{Tx, sql},
};
use std::time::Duration;
use uuid::Uuid;

/// How often the list is looked at.
pub(crate) const EVERY: Duration = Duration::from_secs(60);
/// Uploads taken off the list at once.
const BATCH: i64 = 500;

/// Removes everything of the account of (`issuer`, `subject`), if there
/// is one. The caller holds [`crate::billing::lock`].
pub(crate) async fn account(tx: &mut Tx, issuer: &str, subject: &str) -> sqlx::Result<()> {
    // Requests of its devices hold this row; those under way finish first.
    let account: Option<Uuid> =
        sql!("SELECT id FROM accounts WHERE issuer=$1 AND subject=$2 FOR UPDATE")
            .bind(issuer)
            .bind(subject)
            .scalar_optional(&mut *tx)
            .await?;
    let Some(account) = account else {
        return Ok(());
    };
    // So does the sweep of expired uploads.
    sql!("SELECT account_id FROM storage_accounts WHERE account_id=$1 FOR UPDATE")
        .bind(account)
        .scalar_optional::<Uuid>(&mut *tx)
        .await?;
    for statement in [
        // Sessions first: their tokens end here.
        sql!(
            "DELETE FROM login_sessions
            WHERE device_id IN (SELECT id FROM devices WHERE account_id=$1)"
        ),
        sql!(
            "DELETE FROM push_tokens
            WHERE device_id IN (SELECT id FROM devices WHERE account_id=$1)"
        ),
        sql!(
            "DELETE FROM login_codes WHERE account_id=$1
            OR vault_id IN (SELECT id FROM vaults WHERE billing_account_id=$1)"
        ),
        sql!(
            "DELETE FROM vault_pairings
            WHERE vault_id IN (SELECT id FROM vaults WHERE billing_account_id=$1)
            OR device_id IN (SELECT id FROM devices WHERE account_id=$1)
            OR answered_by IN (SELECT id FROM devices WHERE account_id=$1)"
        ),
        // The keys to its vaults, and those it made to another's.
        sql!(
            "DELETE FROM vault_read_keys WHERE account_id=$1
            OR vault_id IN (SELECT id FROM vaults WHERE billing_account_id=$1)"
        ),
        // A URL works an hour at most (ATOMD_GRANT_SECONDS), and an upload
        // begun just before its end may still land; a pending upload's
        // reservation counts that in already.
        sql!(
            "INSERT INTO removed_uploads(upload_id,remove_after)
            SELECT upload_id, coalesce(reservation_expires_at, completed_at + interval '2 hours')
            FROM storage_objects
            WHERE vault_id IN (SELECT id FROM vaults WHERE billing_account_id=$1)"
        ),
        sql!(
            "DELETE FROM storage_objects
            WHERE vault_id IN (SELECT id FROM vaults WHERE billing_account_id=$1)"
        ),
        sql!(
            "DELETE FROM vault_records
            WHERE vault_id IN (SELECT id FROM vaults WHERE billing_account_id=$1)"
        ),
        sql!(
            "DELETE FROM vault_removed_devices
            WHERE vault_id IN (SELECT id FROM vaults WHERE billing_account_id=$1)"
        ),
        sql!(
            "DELETE FROM vault_heads
            WHERE vault_id IN (SELECT id FROM vaults WHERE billing_account_id=$1)"
        ),
        sql!(
            "DELETE FROM vault_members
            WHERE vault_id IN (SELECT id FROM vaults WHERE billing_account_id=$1)"
        ),
        // What was downloaded today, by its devices and its vaults' keys.
        // After the members: a request that counts holds its member's row first.
        sql!(
            "DELETE FROM download_days WHERE owner=$1
            OR owner IN (SELECT id FROM vaults WHERE billing_account_id=$1)"
        ),
        sql!("DELETE FROM vaults WHERE billing_account_id=$1"),
        // In a vault of someone else (nothing makes such a membership
        // yet): what it wrote there is that vault's, bound to no one.
        sql!("UPDATE vault_heads SET account_id=NULL, device_id=NULL WHERE account_id=$1"),
        sql!("DELETE FROM vault_members WHERE account_id=$1"),
        sql!("DELETE FROM storage_accounts WHERE account_id=$1"),
        sql!("DELETE FROM devices WHERE account_id=$1"),
        sql!("DELETE FROM accounts WHERE id=$1"),
    ] {
        statement.bind(account).execute(&mut *tx).await?;
    }
    // Its event streams, on every instance, find their session gone.
    crate::auth::notify_ended(tx, Uuid::nil()).await
}

/// Removes the bytes of the uploads listed that are due, until none is
/// left or some could not be removed (those are tried again in ten
/// minutes): how many are gone. Two instances at once do no harm.
pub(crate) async fn clear(app: &App) -> sqlx::Result<usize> {
    let mut gone = 0;
    loop {
        let due: Vec<Uuid> = sql!(
            "SELECT upload_id FROM removed_uploads WHERE remove_after<=clock_timestamp()
            ORDER BY remove_after LIMIT $1"
        )
        .bind(BATCH)
        .scalars(&app.db)
        .await?;
        if due.is_empty() {
            return Ok(gone);
        }
        let failed = app.storage.remove(&due).await;
        let mut tx = app.db.begin().await?;
        for id in &due {
            if failed.contains(id) {
                later(&mut tx, *id).await?;
            } else {
                sql!("DELETE FROM removed_uploads WHERE upload_id=$1")
                    .bind(*id)
                    .execute(&mut tx)
                    .await?;
            }
        }
        tx.commit().await?;
        gone += due.len() - failed.len();
        if !failed.is_empty() {
            eprintln!(
                "storage: {} files of deleted vaults or given-up uploads could not be removed; \
                 again in ten minutes",
                failed.len()
            );
            return Ok(gone);
        }
    }
}

async fn later(tx: &mut Tx, id: Uuid) -> sqlx::Result<()> {
    sql!(
        "INSERT INTO removed_uploads(upload_id,remove_after)
        VALUES ($1,clock_timestamp()+interval '10 minutes')
        ON CONFLICT (upload_id) DO UPDATE SET remove_after=excluded.remove_after"
    )
    .bind(id)
    .execute(tx)
    .await
    .map(drop)
}

/// Removes what the uploads `ids`, whose rows are gone, left; those that
/// cannot be removed now are listed, for [`clear`].
pub(crate) async fn discard(app: &App, ids: &[Uuid]) {
    let failed = app.storage.remove(ids).await;
    if failed.is_empty() {
        return;
    }
    let listed = async {
        let mut tx = app.db.begin().await?;
        for id in &failed {
            later(&mut tx, *id).await?;
        }
        tx.commit().await
    };
    if listed.await.is_err() {
        eprintln!(
            "storage: {} given-up uploads could not be removed and stay",
            failed.len()
        );
    }
}
