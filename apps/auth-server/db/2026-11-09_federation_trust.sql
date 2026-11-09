-- P2.9: confianza por proveedor externo (correo verificado) y alta por dominio. Idempotente.
ALTER TABLE oidc_idp ADD COLUMN IF NOT EXISTS trusted_email boolean DEFAULT false NOT NULL;
ALTER TABLE oidc_idp ADD COLUMN IF NOT EXISTS auto_domains varchar(500) DEFAULT '' NOT NULL;
