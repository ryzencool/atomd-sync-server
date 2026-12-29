// The Rust server's SQLite schema (migrations/sqlite/0001_schema.sql), in
// the Durable Object's own SQLite database. The differences: IDs are
// lowercase text (UUIDs hyphenated, sync IDs and digests in hex) rather
// than BLOBs, and their values and times come from the code, not column
// defaults. No push_tokens: this server sends no pushes. `blob_key` signs
// the `/v1/blobs` URLs (the Rust server keeps its key in memory). `first_code`
// keeps the first sign-in code until an account exists, so each start can
// print it again (Workers Logs is the only place it shows).

export const MIGRATIONS: [number, string][] = [
  [
    1,
    `
CREATE TABLE accounts (
    id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 36),
    issuer TEXT NOT NULL CHECK (issuer <> ''),
    subject TEXT NOT NULL CHECK (subject <> ''),
    disabled_at INTEGER,
    created_at INTEGER NOT NULL,
    UNIQUE (issuer, subject)
) STRICT;

CREATE TABLE devices (
    id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 36),
    account_id TEXT NOT NULL REFERENCES accounts,
    encrypted_name BLOB,
    public_key BLOB,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER,
    revoked_at INTEGER,
    UNIQUE (account_id, id)
) STRICT;

CREATE TABLE storage_accounts (
    account_id TEXT PRIMARY KEY NOT NULL REFERENCES accounts,
    quota_bytes INTEGER CHECK (quota_bytes >= 0),
    used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    reserved_bytes INTEGER NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
    max_vaults INTEGER CHECK (max_vaults >= 0),
    max_members_per_vault INTEGER CHECK (max_members_per_vault >= 1),
    writable_until INTEGER,
    entitlement_version INTEGER NOT NULL DEFAULT 0 CHECK (entitlement_version >= 0)
) STRICT;

CREATE TABLE vaults (
    id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 36),
    sync_vault_id TEXT NOT NULL CHECK (length(sync_vault_id) = 32),
    billing_account_id TEXT NOT NULL REFERENCES storage_accounts,
    encrypted_name BLOB,
    region TEXT NOT NULL CHECK (region <> ''),
    revision INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0),
    key_epoch INTEGER NOT NULL DEFAULT 1 CHECK (key_epoch > 0),
    created_at INTEGER NOT NULL,
    deleted_at INTEGER
) STRICT;
CREATE UNIQUE INDEX live_vault_identity ON vaults (billing_account_id, sync_vault_id)
    WHERE deleted_at IS NULL;

CREATE TABLE vault_members (
    vault_id TEXT NOT NULL REFERENCES vaults,
    account_id TEXT NOT NULL REFERENCES accounts,
    role TEXT NOT NULL CHECK (role IN ('owner','editor','viewer')),
    joined_at INTEGER NOT NULL,
    revoked_at INTEGER,
    PRIMARY KEY (vault_id, account_id)
) STRICT;
CREATE UNIQUE INDEX one_live_owner ON vault_members (vault_id)
    WHERE role = 'owner' AND revoked_at IS NULL;
CREATE INDEX my_vaults ON vault_members (account_id, vault_id) WHERE revoked_at IS NULL;

CREATE TABLE vault_heads (
    vault_id TEXT NOT NULL REFERENCES vaults,
    sync_device_id TEXT NOT NULL CHECK (length(sync_device_id) = 32),
    account_id TEXT,
    device_id TEXT,
    encrypted_device_record BLOB,
    encrypted_head BLOB,
    version INTEGER NOT NULL DEFAULT 0 CHECK (version >= 0),
    last_operation_id TEXT,
    updated_at INTEGER NOT NULL,
    key_epoch INTEGER NOT NULL DEFAULT 1 CHECK (key_epoch > 0),
    PRIMARY KEY (vault_id, sync_device_id),
    CHECK ((account_id IS NULL) = (device_id IS NULL)),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, id),
    FOREIGN KEY (vault_id, account_id) REFERENCES vault_members (vault_id, account_id),
    CHECK (encrypted_device_record IS NOT NULL OR encrypted_head IS NOT NULL),
    CHECK ((encrypted_head IS NULL) = (version = 0))
) STRICT;
CREATE INDEX device_heads ON vault_heads (device_id) WHERE device_id IS NOT NULL;

CREATE TABLE vault_records (
    vault_id TEXT NOT NULL REFERENCES vaults,
    record_key TEXT NOT NULL CHECK (record_key IN ('format','keys/vault.key','heads/moved','gc/epoch')),
    data BLOB NOT NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (vault_id, record_key)
) STRICT;

CREATE TABLE storage_objects (
    vault_id TEXT NOT NULL REFERENCES vaults,
    object_key TEXT NOT NULL CHECK (
        (length(object_key) = 73 AND object_key GLOB 'objects/[0-9a-f][0-9a-f]/*'
            AND substr(object_key, 12) NOT GLOB '*[^0-9a-f]*')
        OR (length(object_key) = 38 AND object_key GLOB 'packs/*'
            AND substr(object_key, 7) NOT GLOB '*[^0-9a-f]*')
        OR (length(object_key) = 42 AND object_key GLOB 'packs/*.idx'
            AND substr(object_key, 7, 32) NOT GLOB '*[^0-9a-f]*')),
    size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
    upload_id TEXT NOT NULL UNIQUE CHECK (length(upload_id) = 36),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','ready','deleting')),
    reservation_expires_at INTEGER,
    created_at INTEGER NOT NULL,
    completed_at INTEGER,
    PRIMARY KEY (vault_id, object_key),
    CHECK ((status = 'pending') = (reservation_expires_at IS NOT NULL)),
    CHECK ((status = 'pending') = (completed_at IS NULL))
) STRICT;
CREATE INDEX expired_uploads ON storage_objects (reservation_expires_at) WHERE status = 'pending';

CREATE TABLE login_sessions (
    access_hash TEXT PRIMARY KEY NOT NULL CHECK (length(access_hash) = 64),
    refresh_hash TEXT UNIQUE NOT NULL CHECK (length(refresh_hash) = 64),
    device_id TEXT NOT NULL REFERENCES devices(id),
    access_until INTEGER NOT NULL,
    refresh_until INTEGER NOT NULL,
    CHECK (access_until <= refresh_until),
    CHECK (access_hash <> refresh_hash)
) STRICT;
CREATE INDEX login_sessions_device ON login_sessions(device_id);
CREATE INDEX login_sessions_deadline ON login_sessions(refresh_until);

CREATE TABLE vault_pairings (
    vault_id TEXT NOT NULL REFERENCES vaults,
    id TEXT NOT NULL CHECK (length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    device_id TEXT NOT NULL REFERENCES devices,
    hello BLOB NOT NULL CHECK (length(hello) BETWEEN 1 AND 1024),
    answer BLOB CHECK (length(answer) BETWEEN 1 AND 4096),
    answered_by TEXT REFERENCES devices,
    done BLOB CHECK (length(done) BETWEEN 1 AND 1024),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (vault_id, id)
) STRICT;

CREATE TABLE login_codes (
    code_hash TEXT PRIMARY KEY NOT NULL CHECK (length(code_hash) = 64),
    account_id TEXT REFERENCES accounts,
    vault_id TEXT REFERENCES vaults ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
) STRICT;
CREATE INDEX login_codes_deadline ON login_codes(expires_at);

CREATE TABLE first_code (
    one INTEGER PRIMARY KEY NOT NULL CHECK (one = 1),
    code TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT
`,
  ],
  [
    2,
    `
-- The key /v1/blobs tokens are signed with: made at the first start, kept.
CREATE TABLE blob_key (
    one INTEGER PRIMARY KEY NOT NULL CHECK (one = 1),
    key BLOB NOT NULL CHECK (length(key) = 32)
) STRICT;
`,
  ],
  [
    3,
    `
-- migrations/sqlite/0006_removed_devices.sql.
CREATE TABLE vault_removed_devices (
    vault_id TEXT NOT NULL REFERENCES vaults,
    sync_device_id TEXT NOT NULL CHECK (length(sync_device_id) = 32),
    record BLOB NOT NULL CHECK (length(record) BETWEEN 1 AND 16384),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (vault_id, sync_device_id)
) STRICT;
`,
  ],
  [
    4,
    `
-- migrations/sqlite/0008_refresh_again.sql.
ALTER TABLE login_sessions ADD COLUMN prior_refresh_hash TEXT
    CHECK (length(prior_refresh_hash) = 64);
CREATE UNIQUE INDEX login_sessions_prior ON login_sessions(prior_refresh_hash);
`,
  ],
  [
    5,
    `
-- migrations/sqlite/0009_read_keys.sql.
CREATE TABLE vault_read_keys (
    id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 36),
    vault_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE CHECK (length(key_hash) = 64),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    created_at INTEGER NOT NULL,
    last_used_at INTEGER,
    FOREIGN KEY (vault_id, account_id)
        REFERENCES vault_members (vault_id, account_id) ON DELETE CASCADE,
    FOREIGN KEY (account_id, device_id)
        REFERENCES devices (account_id, id) ON DELETE CASCADE
) STRICT;
CREATE INDEX vault_read_keys_member ON vault_read_keys (vault_id, account_id);
CREATE INDEX vault_read_keys_device ON vault_read_keys (device_id);
`,
  ],
];

/** The tables `/readyz` looks for, as the Rust server's. */
export const TABLES = [
  "accounts",
  "devices",
  "vaults",
  "vault_members",
  "vault_records",
  "vault_heads",
  "storage_accounts",
  "storage_objects",
  "vault_removed_devices",
  "vault_pairings",
  "login_codes",
  "vault_read_keys",
];
