-- P2.2: login title and message per language (es/en). Optional; null keeps the shared text. Idempotent.
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS branding_title_es varchar(80);
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS branding_title_en varchar(80);
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS branding_message_es varchar(280);
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS branding_message_en varchar(280);
