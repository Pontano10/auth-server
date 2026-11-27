-- ASVS nivel 3. Idempotente y compatible con la versión anterior (solo añade).
-- V10.4.14: DPoP (RFC 9449). Apagado por defecto; con él, el cliente exige prueba DPoP y sus
-- tokens quedan ligados a su clave (huella jkt). Registro compartido de pruebas ya usadas.
ALTER TABLE oidc_client ADD COLUMN IF NOT EXISTS dpop_bound_access_tokens boolean DEFAULT false NOT NULL;
COMMENT ON COLUMN oidc_client.dpop_bound_access_tokens IS 'RFC 9449 dpop_bound_access_tokens: exige prueba DPoP y liga los tokens a la clave del cliente';
ALTER TABLE oidc_token ADD COLUMN IF NOT EXISTS dpop_jkt varchar(64);
ALTER TABLE oidc_service_access_token ADD COLUMN IF NOT EXISTS dpop_jkt varchar(64);
CREATE TABLE IF NOT EXISTS oidc_dpop_proof_replay (
  id varchar(64) PRIMARY KEY,
  expires_at timestamp(6) with time zone NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_dpop_proof_replay_expiry ON oidc_dpop_proof_replay (expires_at);

-- V6.3.6: el código por correo como segundo factor, configurable (cliente > aplicación > global).
-- Permitido por defecto: comportamiento actual intacto.
ALTER TABLE oidc_global_security_policy ADD COLUMN IF NOT EXISTS email_mfa_enabled boolean DEFAULT true NOT NULL;
CREATE TABLE IF NOT EXISTS oidc_email_mfa_override (
  scope_key varchar(120) NOT NULL,
  enabled boolean NOT NULL,
  updated_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  CONSTRAINT pk_oidc_email_mfa_override PRIMARY KEY (scope_key)
);
