-- migrations/postgres/0013_refresh_again.sql for SQLite.
ALTER TABLE login_sessions ADD COLUMN prior_refresh_hash BLOB
    CHECK (length(prior_refresh_hash) = 32);
CREATE UNIQUE INDEX login_sessions_prior ON login_sessions(prior_refresh_hash);
