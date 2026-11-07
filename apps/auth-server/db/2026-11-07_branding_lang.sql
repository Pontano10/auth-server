-- P2.2: default language of the hosted pages per app (es/en). Idempotent.
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS branding_lang varchar(2);
