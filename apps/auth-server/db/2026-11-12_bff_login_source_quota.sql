-- Keep pre-migration login transactions consumable until their 600-second expiry.
ALTER TABLE auth_bff_login_transaction ADD COLUMN IF NOT EXISTS source_hash VARCHAR(64);
CREATE INDEX IF NOT EXISTS ix_auth_bff_login_transaction_source
  ON auth_bff_login_transaction (source_hash);
