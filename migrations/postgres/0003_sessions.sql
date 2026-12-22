-- Local preview, isolated sync DB only. No bearer secrets or external subjects.
CREATE TABLE preview_grants (
    code_hash bytea PRIMARY KEY CHECK (octet_length(code_hash) = 32),
    binding_hash bytea NOT NULL CHECK (octet_length(binding_hash) = 32),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz
);

CREATE TABLE login_sessions (
    access_hash bytea PRIMARY KEY CHECK (octet_length(access_hash) = 32),
    refresh_hash bytea UNIQUE NOT NULL CHECK (octet_length(refresh_hash) = 32),
    device_id uuid NOT NULL REFERENCES devices(id),
    access_until timestamptz NOT NULL,
    refresh_until timestamptz NOT NULL,
    CHECK (access_until <= refresh_until),
    CHECK (access_hash <> refresh_hash)
);
CREATE INDEX login_sessions_device ON login_sessions(device_id);
CREATE INDEX login_sessions_deadline ON login_sessions(refresh_until);
