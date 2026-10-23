-- Historical audit artifact. Current pre-production installations use db/schema.sql directly.
-- Apply with authentication traffic stopped, after 2026-10-07_security_audit.sql.
-- Additive migration for MariaDB. Existing tokens remain opaque and keep their original expiry.
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS access_token_format varchar(16) NOT NULL DEFAULT 'INHERIT';
ALTER TABLE oidc_client ADD COLUMN IF NOT EXISTS access_token_format varchar(16) NOT NULL DEFAULT 'INHERIT';
ALTER TABLE oidc_auth_code
  ADD COLUMN IF NOT EXISTS authenticated_at datetime(6) NULL,
  ADD COLUMN IF NOT EXISTS authentication_methods varchar(128) NULL,
  ADD COLUMN IF NOT EXISTS resource varchar(255) NULL;
ALTER TABLE oidc_token
  ADD COLUMN IF NOT EXISTS grant_scopes varchar(512) NULL,
  ADD COLUMN IF NOT EXISTS family_id varchar(36) NULL,
  ADD COLUMN IF NOT EXISTS authenticated_at datetime(6) NULL,
  ADD COLUMN IF NOT EXISTS authentication_methods varchar(128) NULL,
  ADD COLUMN IF NOT EXISTS access_token_format varchar(16) NULL;
CREATE INDEX IF NOT EXISTS ix_token_family ON oidc_token (family_id);
UPDATE oidc_token SET grant_scopes = scopes WHERE grant_scopes IS NULL;
UPDATE oidc_token SET access_token_format = 'OPAQUE' WHERE access_token_format IS NULL;
-- No invented auth_time/amr for historical authorizations. Legacy refresh chains retain the
-- conservative user+client revocation fallback until expiry; new grants have a separate family.
