-- Selector de cuentas del login (estilo Google): qué cuentas han entrado en cada navegador.
-- Aditiva: la versión anterior no usa la tabla (el rollback «volver» sigue funcionando).
CREATE TABLE IF NOT EXISTS oidc_browser_account (
  id varchar(36) NOT NULL,
  device_hash varchar(80) NOT NULL,
  user_id varchar(64) NOT NULL,
  op_session_id varchar(36),
  created_at timestamp(6) with time zone NOT NULL,
  last_used_at timestamp(6) with time zone NOT NULL,
  CONSTRAINT pk_oidc_browser_account PRIMARY KEY (id),
  CONSTRAINT ux_browser_account_device_user UNIQUE (device_hash, user_id),
  CONSTRAINT fk_browser_account_user FOREIGN KEY (user_id) REFERENCES oidc_user (user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_browser_account_user ON oidc_browser_account (user_id);
COMMENT ON TABLE oidc_browser_account IS 'Selector de cuentas del login: cuentas que entraron en un navegador (solo el resumen SHA-256 de su cookie aleatoria) y su última sesión de inicio único';
