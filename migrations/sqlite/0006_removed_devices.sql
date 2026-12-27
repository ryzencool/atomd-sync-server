-- migrations/postgres/0011_removed_devices.sql for SQLite.
CREATE TABLE vault_removed_devices (
    vault_id BLOB NOT NULL REFERENCES vaults,
    sync_device_id BLOB NOT NULL CHECK (length(sync_device_id) = 16),
    record BLOB NOT NULL CHECK (length(record) BETWEEN 1 AND 16384),
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    PRIMARY KEY (vault_id, sync_device_id)
) STRICT;
