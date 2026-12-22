-- A server of one's own: storage without a limit, and sign-in by code.

-- NULL: no limit (a self-hosted server's default).
ALTER TABLE storage_accounts ALTER COLUMN quota_bytes DROP NOT NULL;

-- One-time sign-in codes. Only their SHA-256 is kept. A code without an
-- account makes a new one (an invitation, `atomd-sync-server invite`);
-- with one, it signs another device in to that account (made by a device
-- already signed in).
CREATE TABLE login_codes (
    code_hash bytea PRIMARY KEY CHECK (octet_length(code_hash) = 32),
    account_id uuid REFERENCES accounts,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);
CREATE INDEX login_codes_deadline ON login_codes(expires_at);
