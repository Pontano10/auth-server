-- P2.9: login federado con proveedores OIDC externos. Idempotente.
CREATE TABLE IF NOT EXISTS oidc_idp (
  slug varchar(40) NOT NULL,
  name varchar(100) NOT NULL,
  issuer varchar(512) NOT NULL,
  client_id varchar(255) NOT NULL,
  client_secret_enc text NOT NULL,
  scopes varchar(255) DEFAULT 'openid email' NOT NULL,
  enabled boolean DEFAULT false NOT NULL,
  created_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  updated_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  CONSTRAINT pk_oidc_idp PRIMARY KEY (slug)
);
CREATE TABLE IF NOT EXISTS oidc_idp_app (
  idp_slug varchar(40) NOT NULL,
  app_code varchar(64) NOT NULL,
  CONSTRAINT pk_oidc_idp_app PRIMARY KEY (idp_slug, app_code),
  CONSTRAINT fk_idp_app_idp FOREIGN KEY (idp_slug) REFERENCES oidc_idp (slug) ON DELETE CASCADE,
  CONSTRAINT fk_idp_app_app FOREIGN KEY (app_code) REFERENCES oidc_app (code) ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE TABLE IF NOT EXISTS oidc_external_identity (
  id varchar(36) NOT NULL,
  idp_slug varchar(40) NOT NULL,
  subject varchar(255) NOT NULL,
  user_id varchar(64) NOT NULL,
  linked_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  last_login_at timestamp(6) with time zone,
  CONSTRAINT pk_oidc_external_identity PRIMARY KEY (id),
  CONSTRAINT ux_external_identity UNIQUE (idp_slug, subject),
  CONSTRAINT fk_external_identity_idp FOREIGN KEY (idp_slug) REFERENCES oidc_idp (slug) ON DELETE CASCADE,
  CONSTRAINT fk_external_identity_user FOREIGN KEY (user_id) REFERENCES oidc_user (user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_external_identity_user ON oidc_external_identity (user_id);
