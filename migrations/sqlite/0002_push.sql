-- migrations/postgres/0007_push.sql for SQLite.
CREATE TABLE push_tokens (
    device_id BLOB PRIMARY KEY NOT NULL REFERENCES devices(id),
    service TEXT NOT NULL CHECK (service IN ('apns')),
    token BLOB NOT NULL CHECK (length(token) BETWEEN 1 AND 256),
    environment TEXT NOT NULL CHECK (environment IN ('production','sandbox')),
    updated_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    UNIQUE (service, token)
) STRICT;
