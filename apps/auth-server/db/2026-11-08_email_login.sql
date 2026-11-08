-- P2.6: interruptor global del login por código de correo (lo cambia un superadministrador). Idempotente.
ALTER TABLE oidc_global_security_policy ADD COLUMN IF NOT EXISTS email_login_enabled boolean DEFAULT false NOT NULL;
