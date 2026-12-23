-- Dino ID asked about an account the first time this server sees it:
-- its answer is kept as the account's snapshot, at seq 0 when it had no
-- change yet. A snapshot kept is also how the server knows it asked.
ALTER TABLE billing_snapshots DROP CONSTRAINT billing_snapshots_seq_check;
ALTER TABLE billing_snapshots ADD CONSTRAINT billing_snapshots_seq_check CHECK (seq >= 0);

-- When the quota changes by itself: the sync entitlement's next period
-- (50 GB until a day, 200 MB after it). The server applies the account's
-- snapshot again then; NULL: no change ahead.
ALTER TABLE storage_accounts ADD COLUMN quota_changes_at timestamptz;
CREATE INDEX storage_quota_changes ON storage_accounts (quota_changes_at)
    WHERE quota_changes_at IS NOT NULL;
