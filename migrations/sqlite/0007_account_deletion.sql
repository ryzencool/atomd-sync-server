-- migrations/postgres/0012_account_deletion.sql for SQLite.
ALTER TABLE billing_snapshots ADD COLUMN deleted_ms INTEGER;

CREATE TABLE removed_uploads (
    upload_id BLOB PRIMARY KEY NOT NULL CHECK (length(upload_id) = 16),
    remove_after INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER))
) STRICT;
CREATE INDEX removed_uploads_due ON removed_uploads (remove_after);
