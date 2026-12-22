-- Adding a device: a relay for its messages, sealed end to end
-- (crates/atomd-sync/src/pair.rs). Each lives ten minutes.
CREATE TABLE vault_pairings (
    vault_id uuid NOT NULL REFERENCES vaults,
    id text NOT NULL CHECK (id ~ '^[0-9a-f]{32}$'),
    device_id uuid NOT NULL REFERENCES devices,
    hello bytea NOT NULL CHECK (octet_length(hello) BETWEEN 1 AND 1024),
    answer bytea CHECK (octet_length(answer) BETWEEN 1 AND 4096),
    answered_by uuid REFERENCES devices,
    done bytea CHECK (octet_length(done) BETWEEN 1 AND 1024),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_id, id)
);
