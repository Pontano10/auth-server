-- P2.2: per-app login branding (all optional). Idempotent.
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS branding_title varchar(80);
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS branding_color varchar(7);
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS branding_message varchar(280);
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS branding_logo text;
