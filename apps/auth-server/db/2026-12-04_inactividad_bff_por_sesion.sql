-- Aditiva: las sesiones anteriores mantienen el límite de entorno hasta su siguiente uso.
ALTER TABLE auth_bff_session ADD COLUMN IF NOT EXISTS idle_expires_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS ix_auth_bff_session_idle_expiry ON auth_bff_session (idle_expires_at);
