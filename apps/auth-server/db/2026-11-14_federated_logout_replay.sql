CREATE TABLE IF NOT EXISTS oidc_federated_logout_replay (
  id varchar(64) PRIMARY KEY,
  expires_at timestamp(6) with time zone NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_federated_logout_replay_expiry
  ON oidc_federated_logout_replay (expires_at);
