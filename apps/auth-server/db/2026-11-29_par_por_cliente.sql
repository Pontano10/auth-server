-- ASVS 10.4.13 (L3): un cliente puede exigir PAR (RFC 9126 require_pushed_authorization_requests).
-- Aditiva: la versión anterior ignora la columna.
ALTER TABLE oidc_client ADD COLUMN IF NOT EXISTS require_pushed_authorization_requests boolean DEFAULT false NOT NULL;
COMMENT ON COLUMN oidc_client.require_pushed_authorization_requests IS 'RFC 9126: el cliente solo inicia /authorize con un request_uri de PAR';
