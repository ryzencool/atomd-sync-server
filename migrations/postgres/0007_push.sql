-- Where a device's app is woken when a vault of its account changes
-- (Apple's push service): one address per installation, given by it.
CREATE TABLE push_tokens (
    device_id uuid PRIMARY KEY REFERENCES devices,
    service text NOT NULL CHECK (service IN ('apns')),
    token bytea NOT NULL CHECK (length(token) BETWEEN 1 AND 256),
    environment text NOT NULL CHECK (environment IN ('production','sandbox')),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (service, token)
);
