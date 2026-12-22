-- A device adding another makes its login code for one vault: the new
-- device, signed in with it, learns which vault to wait to be added to.
ALTER TABLE login_codes ADD COLUMN vault_id uuid REFERENCES vaults ON DELETE CASCADE;
