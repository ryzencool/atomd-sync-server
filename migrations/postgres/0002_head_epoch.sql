-- v1 started at epoch 1 and has never supported rotating vault keys.
-- Keep the publishing epoch on each head even if the vault advances later.
ALTER TABLE vault_heads ADD COLUMN key_epoch integer NOT NULL DEFAULT 1 CHECK (key_epoch > 0);
