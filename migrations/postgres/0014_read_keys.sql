-- Read keys: each lets one program read one vault until it is deleted,
-- and nothing else (src/read_keys.rs). Only the key's SHA-256 is kept.
-- A key is its account's: gone with the membership, the vault or the
-- account, and when another device removes the one that made it.
CREATE TABLE vault_read_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    vault_id uuid NOT NULL,
    account_id uuid NOT NULL,
    device_id uuid NOT NULL,
    key_hash bytea NOT NULL UNIQUE CHECK (octet_length(key_hash) = 32),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    FOREIGN KEY (vault_id, account_id)
        REFERENCES vault_members (vault_id, account_id) ON DELETE CASCADE,
    FOREIGN KEY (account_id, device_id)
        REFERENCES devices (account_id, id) ON DELETE CASCADE
);
CREATE INDEX vault_read_keys_member ON vault_read_keys (vault_id, account_id);
CREATE INDEX vault_read_keys_device ON vault_read_keys (device_id);
