//! One authenticated account, not the owner of a caller-selected shared vault.
use crate::db::sql;
use crate::{App, Result, unavailable};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
};
use serde_json::{Value, json};

pub(super) async fn get(
    State(app): State<App>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    if uri.query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let device = app.device(&headers).await?;
    // Single snapshot, no locks on the billing row and no object scans. Missing
    // personal storage is valid for a member of someone else's shared vault;
    // a NULL quota is storage without a limit.
    type Usage = (
        uuid::Uuid,
        bool,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        bool,
    );
    let (account, has_storage, quota, used, reserved, until, expired): Usage = sql!(
        "SELECT a.id, s.account_id IS NOT NULL AS has_storage, s.quota_bytes, s.used_bytes, s.reserved_bytes,
        floor(extract(epoch FROM s.writable_until)*1000)::bigint AS until_ms,
        s.writable_until IS NOT NULL AND s.writable_until<=statement_timestamp() AS expired
        FROM devices d JOIN accounts a ON a.id=d.account_id
        LEFT JOIN storage_accounts s ON s.account_id=a.id
        WHERE d.id=$1 AND d.revoked_at IS NULL AND a.disabled_at IS NULL"
    )
    .bind(device)
    .fetch_optional(&app.db)
    .await
    .map_err(unavailable)?
    .ok_or(StatusCode::UNAUTHORIZED)?;
    let storage = has_storage.then(|| {
        json!({
            "quotaBytes": quota.map(|q| q.to_string()),
            "usedBytes": used.unwrap_or(0).to_string(),
            "reservedBytes": reserved.unwrap_or(0).to_string(),
            "writableUntilMs": until.map(|ms| ms.to_string()),
            "expired": expired,
        })
    });
    Ok(Json(json!({"accountId":account, "storage":storage})))
}
