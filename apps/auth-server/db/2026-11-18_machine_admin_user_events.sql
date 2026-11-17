-- P2.15: bloqueo de una persona en UNA aplicación (no de la cuenta global), pedido por clientes de máquina.
CREATE TABLE IF NOT EXISTS oidc_user_app_block (
  user_id varchar(64) NOT NULL,
  app_id bigint NOT NULL,
  blocked_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  blocked_by varchar(160) NOT NULL,
  CONSTRAINT pk_oidc_user_app_block PRIMARY KEY (user_id, app_id),
  CONSTRAINT fk_user_app_block_user FOREIGN KEY (user_id) REFERENCES oidc_user (user_id) ON UPDATE CASCADE,
  CONSTRAINT fk_user_app_block_app FOREIGN KEY (app_id) REFERENCES oidc_app (id) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_oidc_user_app_block_app_id ON oidc_user_app_block (app_id);

-- P2.14: webhook de eventos de ciclo de vida de usuario, por aplicación; apagado por defecto.
CREATE TABLE IF NOT EXISTS oidc_app_webhook (
  app_id bigint NOT NULL,
  enabled boolean DEFAULT false NOT NULL,
  url varchar(500),
  secret_current text,
  secret_previous text,
  previous_valid_until timestamp(6) with time zone,
  secret_rotated_at timestamp(6) with time zone,
  updated_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  CONSTRAINT pk_oidc_app_webhook PRIMARY KEY (app_id),
  CONSTRAINT fk_app_webhook_app FOREIGN KEY (app_id) REFERENCES oidc_app (id) ON UPDATE CASCADE ON DELETE CASCADE
);
