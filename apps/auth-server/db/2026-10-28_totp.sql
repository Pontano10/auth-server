-- TOTP (RFC 6238) as a second factor. The secret is stored sealed with the server key.
CREATE TABLE IF NOT EXISTS oidc_user_totp (
  user_id varchar(64) NOT NULL,
  secret varchar(512) NOT NULL,
  created_at timestamp(6) with time zone NOT NULL,
  confirmed_at timestamp(6) with time zone,
  last_step bigint DEFAULT 0 NOT NULL,
  failed_confirmations integer DEFAULT 0 NOT NULL,
  CONSTRAINT pk_oidc_user_totp PRIMARY KEY (user_id),
  CONSTRAINT fk_user_totp_user FOREIGN KEY (user_id) REFERENCES oidc_user (user_id) ON DELETE CASCADE
);
