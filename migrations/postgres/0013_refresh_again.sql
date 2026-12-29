-- The refresh token the last one replaced: good until the client first uses
-- what it was given instead. A phone put to sleep as it renews its login
-- may never have received it.
ALTER TABLE login_sessions ADD COLUMN prior_refresh_hash bytea UNIQUE
    CHECK (octet_length(prior_refresh_hash) = 32);
