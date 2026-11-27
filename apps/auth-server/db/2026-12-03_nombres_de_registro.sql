-- Suggested login identifier and independent optional personal name for invitations.
ALTER TABLE oidc_invitation ADD COLUMN IF NOT EXISTS username varchar(64);
ALTER TABLE oidc_invitation ADD COLUMN IF NOT EXISTS display_name varchar(100);
