-- Contador global de fallos por usuario entre aplicaciones. Idempotente; schema.sql contiene lo mismo.
ALTER TABLE oidc_user ADD COLUMN IF NOT EXISTS global_pwd_attempts integer DEFAULT 0 NOT NULL;
ALTER TABLE oidc_user ADD COLUMN IF NOT EXISTS global_mfa_attempts integer DEFAULT 0 NOT NULL;
ALTER TABLE oidc_user ADD COLUMN IF NOT EXISTS global_lock_pwd_until timestamp(6) with time zone;
ALTER TABLE oidc_user ADD COLUMN IF NOT EXISTS global_lock_mfa_until timestamp(6) with time zone;
