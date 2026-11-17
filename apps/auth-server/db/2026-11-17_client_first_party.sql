-- Cliente propio (first-party): omite la pantalla de consentimiento. Apagado por defecto;
-- solo lo activa el superadministrador global, en clientes confidenciales (P2.17, DA-03).
ALTER TABLE oidc_client ADD COLUMN IF NOT EXISTS first_party boolean DEFAULT false NOT NULL;
COMMENT ON COLUMN oidc_client.first_party IS 'Cliente propio de la instalación: el consentimiento se registra sin mostrar la pantalla, salvo prompt=consent';
