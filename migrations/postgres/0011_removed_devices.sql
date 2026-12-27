-- A device removed from a vault: the mark another device of it left,
-- sealed (crates/atomd-sync/src/removal.rs). Not tied to vault_heads: a
-- vault moved here brings the marks of devices that never wrote here.
CREATE TABLE vault_removed_devices (
    vault_id uuid NOT NULL REFERENCES vaults,
    sync_device_id bytea NOT NULL CHECK (octet_length(sync_device_id) = 16),
    record bytea NOT NULL CHECK (octet_length(record) BETWEEN 1 AND 16384),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_id, sync_device_id)
);
