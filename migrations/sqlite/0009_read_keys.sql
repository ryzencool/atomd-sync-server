-- migrations/postgres/0014_read_keys.sql for SQLite.
CREATE TABLE vault_read_keys (
    id BLOB PRIMARY KEY NOT NULL DEFAULT (unhex(
        hex(randomblob(6)) || '4' || substr(hex(randomblob(2)), 2)
        || substr('89AB', 1 + (random() & 3), 1) || substr(hex(randomblob(2)), 2)
        || hex(randomblob(6)))) CHECK (length(id) = 16),
    vault_id BLOB NOT NULL,
    account_id BLOB NOT NULL,
    device_id BLOB NOT NULL,
    key_hash BLOB NOT NULL UNIQUE CHECK (length(key_hash) = 32),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    last_used_at INTEGER,
    FOREIGN KEY (vault_id, account_id)
        REFERENCES vault_members (vault_id, account_id) ON DELETE CASCADE,
    FOREIGN KEY (account_id, device_id)
        REFERENCES devices (account_id, id) ON DELETE CASCADE
) STRICT;
CREATE INDEX vault_read_keys_member ON vault_read_keys (vault_id, account_id);
CREATE INDEX vault_read_keys_device ON vault_read_keys (device_id);
