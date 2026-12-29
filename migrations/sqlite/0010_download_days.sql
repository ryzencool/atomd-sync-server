-- migrations/postgres/0015_download_days.sql for SQLite.
CREATE TABLE download_days (
    owner BLOB NOT NULL CHECK (length(owner) = 16),
    reader TEXT NOT NULL CHECK (reader IN ('devices','keys')),
    day INTEGER NOT NULL,
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    stored INTEGER NOT NULL DEFAULT 0 CHECK (stored >= 0),
    measured_at INTEGER,
    met_at INTEGER,
    PRIMARY KEY (owner, reader, day)
) STRICT;
