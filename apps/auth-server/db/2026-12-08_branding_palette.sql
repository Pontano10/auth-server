-- P2.2: per-app palette (light and dark #rrggbb colours, JSON) and footer text of the login pages.
-- Optional; null keeps the default look. Additive and idempotent, so `volver` keeps working.
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS branding_palette text;
ALTER TABLE oidc_app ADD COLUMN IF NOT EXISTS branding_footer varchar(80);
