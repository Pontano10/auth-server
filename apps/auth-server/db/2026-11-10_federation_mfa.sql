-- P2.9: el proveedor externo puede dar por cumplido el segundo factor (amr con mfa). Apagado por defecto. Idempotente.
ALTER TABLE oidc_idp ADD COLUMN IF NOT EXISTS trusted_mfa boolean DEFAULT false NOT NULL;
