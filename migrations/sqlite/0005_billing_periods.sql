-- migrations/postgres/0010_billing_periods.sql for SQLite: a CHECK
-- changes by making the table again.
CREATE TABLE billing_snapshots_new (
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    subject TEXT NOT NULL CHECK (subject <> ''),
    product TEXT NOT NULL CHECK (product <> ''),
    seq INTEGER NOT NULL CHECK (seq >= 0),
    snapshot TEXT NOT NULL,
    received_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    PRIMARY KEY (issuer, subject, product)
) STRICT;
INSERT INTO billing_snapshots_new SELECT issuer, subject, product, seq, snapshot, received_at
    FROM billing_snapshots;
DROP TABLE billing_snapshots;
ALTER TABLE billing_snapshots_new RENAME TO billing_snapshots;

ALTER TABLE storage_accounts ADD COLUMN quota_changes_at INTEGER;
CREATE INDEX storage_quota_changes ON storage_accounts (quota_changes_at)
    WHERE quota_changes_at IS NOT NULL;
