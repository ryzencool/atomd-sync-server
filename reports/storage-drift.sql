-- Operator-only, single-snapshot report. Run on the isolated sync database
-- in a read-only transaction. No repairs, object reads or physical deletes.
WITH totals AS (
    SELECT v.billing_account_id AS account_id,
           sum(o.size_bytes) FILTER (WHERE o.status IN ('ready','deleting')) AS used,
           sum(o.size_bytes) FILTER (WHERE o.status='pending') AS reserved,
           sum(o.size_bytes) FILTER (WHERE o.status='pending'
               AND o.reservation_expires_at <= statement_timestamp()) AS expired
    FROM storage_objects o JOIN vaults v ON v.id=o.vault_id
    GROUP BY v.billing_account_id
)
SELECT s.account_id,
       s.used_bytes AS recorded_used, coalesce(t.used, 0)::bigint AS indexed_used,
       s.reserved_bytes AS recorded_reserved, coalesce(t.reserved, 0)::bigint AS indexed_reserved,
       coalesce(t.expired, 0)::bigint AS expired_reserved
FROM storage_accounts s LEFT JOIN totals t ON t.account_id=s.account_id
WHERE s.used_bytes <> coalesce(t.used, 0)
   OR s.reserved_bytes <> coalesce(t.reserved, 0)
   OR coalesce(t.expired, 0) > 0
ORDER BY s.account_id;
