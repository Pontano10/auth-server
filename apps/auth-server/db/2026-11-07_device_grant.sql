-- P2.7: RFC 8628 device authorization requests. Idempotent.
CREATE TABLE IF NOT EXISTS oidc_device_grant (
  id varchar(36) NOT NULL,
  device_code_hash varchar(128) NOT NULL,
  user_code_hash varchar(128) NOT NULL,
  client_id varchar(100) NOT NULL,
  scopes varchar(512) NOT NULL,
  status varchar(16) DEFAULT 'PENDING' NOT NULL,
  created_at timestamp(6) with time zone NOT NULL,
  expires_at timestamp(6) with time zone NOT NULL,
  poll_interval integer NOT NULL,
  last_poll_at timestamp(6) with time zone,
  requester_ip varchar(64),
  auth_code varchar(256),
  code_verifier varchar(128),
  CONSTRAINT pk_oidc_device_grant PRIMARY KEY (id),
  CONSTRAINT ux_device_code UNIQUE (device_code_hash),
  CONSTRAINT ux_device_user_code UNIQUE (user_code_hash)
);
CREATE INDEX IF NOT EXISTS ix_device_grant_expires ON oidc_device_grant (expires_at);
COMMENT ON TABLE oidc_device_grant IS 'Solicitud de autorización de dispositivo (RFC 8628); los códigos se guardan como hash';
