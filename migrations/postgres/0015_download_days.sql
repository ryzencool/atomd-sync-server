-- What was given out to download in a day (src/limits.rs): a row for an
-- account's devices together and one for a vault's read keys together.
-- Empty unless a daily limit is set; old days are removed.
CREATE TABLE download_days (
    owner uuid NOT NULL,
    reader text NOT NULL CHECK (reader IN ('devices','keys')),
    day bigint NOT NULL,
    bytes bigint NOT NULL CHECK (bytes >= 0),
    stored bigint NOT NULL DEFAULT 0 CHECK (stored >= 0),
    measured_at timestamptz,
    met_at timestamptz,
    PRIMARY KEY (owner, reader, day)
);
