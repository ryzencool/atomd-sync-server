-- Empty, dedicated PostgreSQL database. Run once as the migration owner.
CREATE TABLE accounts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    issuer text NOT NULL CHECK (issuer <> ''),
    subject text NOT NULL CHECK (subject <> ''),
    disabled_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);

CREATE TABLE devices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL REFERENCES accounts,
    encrypted_name bytea,
    public_key bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz,
    revoked_at timestamptz,
    UNIQUE (account_id, id)
);

CREATE TABLE storage_accounts (
    account_id uuid PRIMARY KEY REFERENCES accounts,
    quota_bytes bigint NOT NULL DEFAULT 0 CHECK (quota_bytes >= 0),
    used_bytes bigint NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    reserved_bytes bigint NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
    max_vaults integer CHECK (max_vaults >= 0),
    max_members_per_vault integer CHECK (max_members_per_vault >= 1),
    writable_until timestamptz,
    entitlement_version bigint NOT NULL DEFAULT 0 CHECK (entitlement_version >= 0)
);

CREATE TABLE vaults (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    sync_vault_id bytea NOT NULL CHECK (octet_length(sync_vault_id) = 16),
    billing_account_id uuid NOT NULL REFERENCES storage_accounts,
    encrypted_name bytea,
    region text NOT NULL CHECK (region <> ''),
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    key_epoch integer NOT NULL DEFAULT 1 CHECK (key_epoch > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz
);
-- A copied client ID must not reserve the namespace of another tenant.
CREATE UNIQUE INDEX live_vault_identity ON vaults (billing_account_id, sync_vault_id)
    WHERE deleted_at IS NULL;

CREATE TABLE vault_members (
    vault_id uuid NOT NULL REFERENCES vaults,
    account_id uuid NOT NULL REFERENCES accounts,
    role text NOT NULL CHECK (role IN ('owner','editor','viewer')),
    joined_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    PRIMARY KEY (vault_id, account_id)
);
CREATE UNIQUE INDEX one_live_owner ON vault_members (vault_id)
    WHERE role = 'owner' AND revoked_at IS NULL;
CREATE INDEX my_vaults ON vault_members (account_id, vault_id) WHERE revoked_at IS NULL;

-- A device record can precede a head. Imported records have no writable binding.
CREATE TABLE vault_heads (
    vault_id uuid NOT NULL REFERENCES vaults,
    sync_device_id bytea NOT NULL CHECK (octet_length(sync_device_id) = 16),
    account_id uuid,
    device_id uuid,
    encrypted_device_record bytea,
    encrypted_head bytea,
    version bigint NOT NULL DEFAULT 0 CHECK (version >= 0),
    last_operation_id uuid,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_id, sync_device_id),
    FOREIGN KEY (account_id, device_id) REFERENCES devices (account_id, id) MATCH FULL,
    FOREIGN KEY (vault_id, account_id) REFERENCES vault_members (vault_id, account_id),
    CHECK (encrypted_device_record IS NOT NULL OR encrypted_head IS NOT NULL),
    CHECK ((encrypted_head IS NULL) = (version = 0))
);
CREATE INDEX device_heads ON vault_heads (device_id) WHERE device_id IS NOT NULL;

CREATE TABLE vault_records (
    vault_id uuid NOT NULL REFERENCES vaults,
    record_key text NOT NULL CHECK (record_key IN ('format','keys/vault.key','heads/moved','gc/epoch')),
    data bytea NOT NULL,
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_id, record_key)
);

-- Index physical remote keys, not the objects inside an encrypted pack.
CREATE TABLE storage_objects (
    vault_id uuid NOT NULL REFERENCES vaults,
    object_key text NOT NULL CHECK (object_key ~ '^(objects/[0-9a-f]{2}/[0-9a-f]{62}|packs/[0-9a-f]{32}([.]idx)?)$'),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    upload_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','ready','deleting')),
    reservation_expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    PRIMARY KEY (vault_id, object_key),
    CHECK ((status = 'pending') = (reservation_expires_at IS NOT NULL)),
    CHECK ((status = 'pending') = (completed_at IS NULL))
);
CREATE INDEX expired_uploads ON storage_objects (reservation_expires_at) WHERE status = 'pending';
