-- P2.13: registro abierto por aplicación (apagado por defecto; sin fila = apagado). Aditiva.
CREATE TABLE IF NOT EXISTS oidc_app_self_registration (
  app_id bigint NOT NULL,
  enabled boolean DEFAULT false NOT NULL,
  default_role_id bigint,
  terms_version varchar(64),
  terms_url varchar(500),
  updated_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  CONSTRAINT pk_oidc_app_self_registration PRIMARY KEY (app_id),
  CONSTRAINT fk_app_self_reg_app FOREIGN KEY (app_id) REFERENCES oidc_app (id) ON UPDATE CASCADE ON DELETE CASCADE,
  CONSTRAINT fk_app_self_reg_role FOREIGN KEY (default_role_id) REFERENCES oidc_role (id) ON DELETE SET NULL
);

-- Solicitudes de alta pendientes o consumidas. El correo va sellado y se borra al consumir o caducar;
-- para límites y deduplicación solo queda su HMAC.
CREATE TABLE IF NOT EXISTS oidc_registration_request (
  id varchar(36) NOT NULL,
  app_id bigint NOT NULL,
  email_hash varchar(64) NOT NULL,
  email_sealed text,
  secret_hash varchar(64) NOT NULL,
  terms_version varchar(64),
  terms_accepted_at timestamp(6) with time zone,
  attempts integer DEFAULT 0 NOT NULL,
  created_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  expires_at timestamp(6) with time zone NOT NULL,
  consumed_at timestamp(6) with time zone,
  revoked_at timestamp(6) with time zone,
  user_id varchar(64),
  CONSTRAINT pk_oidc_registration_request PRIMARY KEY (id),
  CONSTRAINT fk_registration_request_app FOREIGN KEY (app_id) REFERENCES oidc_app (id) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_registration_request_email ON oidc_registration_request (app_id, email_hash);
CREATE INDEX IF NOT EXISTS ix_registration_request_expires ON oidc_registration_request (expires_at);
CREATE INDEX IF NOT EXISTS ix_registration_request_user ON oidc_registration_request (user_id);
-- Open registration looks addresses up without case (Spring Data IgnoreCase = upper()).
CREATE INDEX IF NOT EXISTS ix_user_email_upper ON oidc_user (upper(email));
