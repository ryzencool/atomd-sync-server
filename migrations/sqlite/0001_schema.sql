-- The schema of migrations/postgres/0001…0005 for SQLite, in one step.
-- IDs are 16-byte BLOBs (version 4 UUIDs); times are milliseconds since
-- 1970 (INTEGER). Tables are STRICT: a value of the wrong type is refused.

CREATE TABLE accounts (
    id BLOB PRIMARY KEY NOT NULL DEFAULT (unhex(
        hex(randomblob(6)) || '4' || substr(hex(randomblob(2)), 2)
        || substr('89AB', 1 + (random() & 3), 1) || substr(hex(randomblob(2)), 2)
        || hex(randomblob(6)))) CHECK (length(id) = 16),
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    subject TEXT NOT NULL CHECK (subject <> ''),
    disabled_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    UNIQUE (issuer, subject)
) STRICT;

CREATE TABLE devices (
    id BLOB PRIMARY KEY NOT NULL DEFAULT (unhex(
        hex(randomblob(6)) || '4' || substr(hex(randomblob(2)), 2)
        || substr('89AB', 1 + (random() & 3), 1) || substr(hex(randomblob(2)), 2)
        || hex(randomblob(6)))) CHECK (length(id) = 16),
    account_id BLOB NOT NULL REFERENCES accounts,
    encrypted_name BLOB,
    public_key BLOB,
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    last_seen_at INTEGER,
    revoked_at INTEGER,
    UNIQUE (account_id, id)
) STRICT;

-- NULL quota: no limit (a self-hosted server's default).
CREATE TABLE storage_accounts (
    account_id BLOB PRIMARY KEY NOT NULL REFERENCES accounts,
    quota_bytes INTEGER CHECK (quota_bytes >= 0),
    used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    reserved_bytes INTEGER NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
    max_vaults INTEGER CHECK (max_vaults >= 0),
    max_members_per_vault INTEGER CHECK (max_members_per_vault >= 1),
    writable_until INTEGER,
    entitlement_version INTEGER NOT NULL DEFAULT 0 CHECK (entitlement_version >= 0)
) STRICT;

CREATE TABLE vaults (
    id BLOB PRIMARY KEY NOT NULL DEFAULT (unhex(
        hex(randomblob(6)) || '4' || substr(hex(randomblob(2)), 2)
        || substr('89AB', 1 + (random() & 3), 1) || substr(hex(randomblob(2)), 2)
        || hex(randomblob(6)))) CHECK (length(id) = 16),
    sync_vault_id BLOB NOT NULL CHECK (length(sync_vault_id) = 16),
    billing_account_id BLOB NOT NULL REFERENCES storage_accounts,
    encrypted_name BLOB,
    region TEXT NOT NULL CHECK (region <> ''),
    revision INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0),
    key_epoch INTEGER NOT NULL DEFAULT 1 CHECK (key_epoch > 0),
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    deleted_at INTEGER
) STRICT;
-- A copied client ID must not reserve the namespace of another tenant.
CREATE UNIQUE INDEX live_vault_identity ON vaults (billing_account_id, sync_vault_id)
    WHERE deleted_at IS NULL;

CREATE TABLE vault_members (
    vault_id BLOB NOT NULL REFERENCES vaults,
    account_id BLOB NOT NULL REFERENCES accounts,
    role TEXT NOT NULL CHECK (role IN ('owner','editor','viewer')),
    joined_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    revoked_at INTEGER,
    PRIMARY KEY (vault_id, account_id)
) STRICT;
CREATE UNIQUE INDEX one_live_owner ON vault_members (vault_id)
    WHERE role = 'owner' AND revoked_at IS NULL;
CREATE INDEX my_vaults ON vault_members (account_id, vault_id) WHERE revoked_at IS NULL;

-- A device record can precede a head. Imported records have no writable binding.
CREATE TABLE vault_heads (
    vault_id BLOB NOT NULL REFERENCES vaults,
    sync_device_id BLOB NOT NULL CHECK (length(sync_device_id) = 16),
    account_id BLOB,
    device_id BLOB,
    encrypted_device_record BLOB,
    encrypted_head BLOB,
    version INTEGER NOT NULL DEFAULT 0 CHECK (version >= 0),
    last_operation_id BLOB,
    updated_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    -- Kept per head: the vault's epoch may advance later.
    key_epoch INTEGER NOT NULL DEFAULT 1 CHECK (key_epoch > 0),
    PRIMARY KEY (vault_id, sync_device_id),
    -- PostgreSQL's MATCH FULL: both or neither.
    CHECK ((account_id IS NULL) = (device_id IS NULL)),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, id),
    FOREIGN KEY (vault_id, account_id) REFERENCES vault_members (vault_id, account_id),
    CHECK (encrypted_device_record IS NOT NULL OR encrypted_head IS NOT NULL),
    CHECK ((encrypted_head IS NULL) = (version = 0))
) STRICT;
CREATE INDEX device_heads ON vault_heads (device_id) WHERE device_id IS NOT NULL;

CREATE TABLE vault_records (
    vault_id BLOB NOT NULL REFERENCES vaults,
    record_key TEXT NOT NULL CHECK (record_key IN ('format','keys/vault.key','heads/moved','gc/epoch')),
    data BLOB NOT NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    updated_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    PRIMARY KEY (vault_id, record_key)
) STRICT;

-- Index physical remote keys, not the objects inside an encrypted pack:
-- objects/<2 hex>/<62 hex>, packs/<32 hex> and packs/<32 hex>.idx.
CREATE TABLE storage_objects (
    vault_id BLOB NOT NULL REFERENCES vaults,
    object_key TEXT NOT NULL CHECK (
        (length(object_key) = 73 AND object_key GLOB 'objects/[0-9a-f][0-9a-f]/*'
            AND substr(object_key, 12) NOT GLOB '*[^0-9a-f]*')
        OR (length(object_key) = 38 AND object_key GLOB 'packs/*'
            AND substr(object_key, 7) NOT GLOB '*[^0-9a-f]*')
        OR (length(object_key) = 42 AND object_key GLOB 'packs/*.idx'
            AND substr(object_key, 7, 32) NOT GLOB '*[^0-9a-f]*')),
    size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
    upload_id BLOB NOT NULL UNIQUE DEFAULT (unhex(
        hex(randomblob(6)) || '4' || substr(hex(randomblob(2)), 2)
        || substr('89AB', 1 + (random() & 3), 1) || substr(hex(randomblob(2)), 2)
        || hex(randomblob(6)))) CHECK (length(upload_id) = 16),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','ready','deleting')),
    reservation_expires_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    completed_at INTEGER,
    PRIMARY KEY (vault_id, object_key),
    CHECK ((status = 'pending') = (reservation_expires_at IS NOT NULL)),
    CHECK ((status = 'pending') = (completed_at IS NULL))
) STRICT;
CREATE INDEX expired_uploads ON storage_objects (reservation_expires_at) WHERE status = 'pending';

-- Local preview only. No bearer secrets or external subjects.
CREATE TABLE preview_grants (
    code_hash BLOB PRIMARY KEY NOT NULL CHECK (length(code_hash) = 32),
    binding_hash BLOB NOT NULL CHECK (length(binding_hash) = 32),
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
) STRICT;

CREATE TABLE login_sessions (
    access_hash BLOB PRIMARY KEY NOT NULL CHECK (length(access_hash) = 32),
    refresh_hash BLOB UNIQUE NOT NULL CHECK (length(refresh_hash) = 32),
    device_id BLOB NOT NULL REFERENCES devices(id),
    access_until INTEGER NOT NULL,
    refresh_until INTEGER NOT NULL,
    CHECK (access_until <= refresh_until),
    CHECK (access_hash <> refresh_hash)
) STRICT;
CREATE INDEX login_sessions_device ON login_sessions(device_id);
CREATE INDEX login_sessions_deadline ON login_sessions(refresh_until);

-- Adding a device: a relay for its messages, sealed end to end. Each
-- lives ten minutes.
CREATE TABLE vault_pairings (
    vault_id BLOB NOT NULL REFERENCES vaults,
    id TEXT NOT NULL CHECK (length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    device_id BLOB NOT NULL REFERENCES devices,
    hello BLOB NOT NULL CHECK (length(hello) BETWEEN 1 AND 1024),
    answer BLOB CHECK (length(answer) BETWEEN 1 AND 4096),
    answered_by BLOB REFERENCES devices,
    done BLOB CHECK (length(done) BETWEEN 1 AND 1024),
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    PRIMARY KEY (vault_id, id)
) STRICT;

-- One-time sign-in codes; only their SHA-256 is kept. Without an
-- account a code makes a new one; with one, it signs another device in,
-- to be added to the vault it names when it names one.
CREATE TABLE login_codes (
    code_hash BLOB PRIMARY KEY NOT NULL CHECK (length(code_hash) = 32),
    account_id BLOB REFERENCES accounts,
    vault_id BLOB REFERENCES vaults ON DELETE CASCADE,
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec')*1000 AS INTEGER)),
    expires_at INTEGER NOT NULL,
    used_at INTEGER
) STRICT;
CREATE INDEX login_codes_deadline ON login_codes(expires_at);
