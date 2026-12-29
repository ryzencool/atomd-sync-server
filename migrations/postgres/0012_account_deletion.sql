-- When the account was last deleted (in this product: its Dino ID stays,
-- and may come back with a new, empty account), by Dino ID's clock, in
-- milliseconds since 1970: what it had here until then is gone, and the
-- tokens issued until then are refused.
ALTER TABLE billing_snapshots ADD COLUMN deleted_ms bigint;

-- Uploads whose rows are gone and whose bytes are still to be removed
-- from the storage, in the background, each until it is done. Not before
-- `remove_after`: what a URL handed out earlier may still bring is
-- removed too.
CREATE TABLE removed_uploads (
    upload_id uuid PRIMARY KEY,
    remove_after timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX removed_uploads_due ON removed_uploads (remove_after);
