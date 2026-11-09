-- P2.6: el login por código de correo puede apagarse por aplicación o por cliente (cliente > aplicación). Idempotente.
CREATE TABLE IF NOT EXISTS oidc_email_login_override (
  scope_key varchar(120) NOT NULL,
  enabled boolean NOT NULL,
  updated_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  CONSTRAINT pk_oidc_email_login_override PRIMARY KEY (scope_key)
);
