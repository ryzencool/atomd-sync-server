-- migrations/postgres/0009_billing.sql for SQLite.
CREATE TABLE billing_snapshots (
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    subject TEXT NOT NULL CHECK (subject <> ''),
    product TEXT NOT NULL CHECK (product <> ''),
    seq INTEGER NOT NULL CHECK (seq > 0),
    snapshot TEXT NOT NULL,
    received_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    PRIMARY KEY (issuer, subject, product)
) STRICT;

CREATE TABLE billing_feed (
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    product TEXT NOT NULL CHECK (product <> ''),
    after_seq INTEGER NOT NULL CHECK (after_seq >= 0),
    updated_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    PRIMARY KEY (issuer, product)
) STRICT;
