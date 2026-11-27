CREATE TABLE IF NOT EXISTS SPRING_SESSION (
  PRIMARY_ID CHAR(36) NOT NULL PRIMARY KEY,
  SESSION_ID CHAR(36) NOT NULL UNIQUE,
  CREATION_TIME BIGINT NOT NULL,
  LAST_ACCESS_TIME BIGINT NOT NULL,
  MAX_INACTIVE_INTERVAL INT NOT NULL,
  EXPIRY_TIME BIGINT NOT NULL,
  PRINCIPAL_NAME VARCHAR(100)
);
CREATE INDEX IF NOT EXISTS SPRING_SESSION_IX2 ON SPRING_SESSION (EXPIRY_TIME);
CREATE INDEX IF NOT EXISTS SPRING_SESSION_IX3 ON SPRING_SESSION (PRINCIPAL_NAME);
CREATE TABLE IF NOT EXISTS SPRING_SESSION_ATTRIBUTES (
  SESSION_PRIMARY_ID CHAR(36) NOT NULL,
  ATTRIBUTE_NAME VARCHAR(200) NOT NULL,
  ATTRIBUTE_BYTES BYTEA NOT NULL,
  PRIMARY KEY (SESSION_PRIMARY_ID, ATTRIBUTE_NAME),
  FOREIGN KEY (SESSION_PRIMARY_ID) REFERENCES SPRING_SESSION(PRIMARY_ID) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS SPRING_SESSION_ATTRIBUTES_IX1
  ON SPRING_SESSION_ATTRIBUTES (SESSION_PRIMARY_ID);

CREATE TABLE IF NOT EXISTS auth_bff_session (
  session_hash VARCHAR(71) PRIMARY KEY,
  payload TEXT NOT NULL,
  payload_version SMALLINT NOT NULL,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL,
  last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
  expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
  idle_expires_at TIMESTAMP WITH TIME ZONE,
  sid_hash VARCHAR(64),
  sub_hash VARCHAR(64)
);
CREATE INDEX IF NOT EXISTS ix_auth_bff_session_expiry ON auth_bff_session (expires_at, last_seen_at);
CREATE INDEX IF NOT EXISTS ix_auth_bff_session_sid ON auth_bff_session (sid_hash);
CREATE INDEX IF NOT EXISTS ix_auth_bff_session_sub ON auth_bff_session (sub_hash);

CREATE TABLE IF NOT EXISTS auth_bff_capacity_guard (
  capacity_name VARCHAR(32) PRIMARY KEY CHECK (capacity_name IN ('sessions', 'login-transactions'))
);
INSERT INTO auth_bff_capacity_guard (capacity_name)
  SELECT 'sessions' WHERE NOT EXISTS (
    SELECT 1 FROM auth_bff_capacity_guard WHERE capacity_name = 'sessions'
  );
INSERT INTO auth_bff_capacity_guard (capacity_name)
  SELECT 'login-transactions' WHERE NOT EXISTS (
    SELECT 1 FROM auth_bff_capacity_guard WHERE capacity_name = 'login-transactions'
  );

CREATE TABLE IF NOT EXISTS auth_bff_login_transaction (
  transaction_hash VARCHAR(71) PRIMARY KEY,
  payload TEXT NOT NULL,
  payload_version SMALLINT NOT NULL,
  started_at TIMESTAMP WITH TIME ZONE NOT NULL,
  expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
  source_hash VARCHAR(64)
);
CREATE INDEX IF NOT EXISTS ix_auth_bff_login_transaction_expiry
  ON auth_bff_login_transaction (expires_at);
CREATE INDEX IF NOT EXISTS ix_auth_bff_login_transaction_source
  ON auth_bff_login_transaction (source_hash);

CREATE TABLE IF NOT EXISTS auth_rate_limit_bucket (
  bucket_hash VARCHAR(64) PRIMARY KEY,
  window_started_at TIMESTAMP WITH TIME ZONE NOT NULL,
  hit_count INTEGER NOT NULL,
  expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_auth_rate_limit_bucket_expiry
  ON auth_rate_limit_bucket (expires_at);
CREATE TABLE IF NOT EXISTS auth_rate_limit_capacity_guard (
  capacity_key SMALLINT PRIMARY KEY CHECK (capacity_key = 1)
);
INSERT INTO auth_rate_limit_capacity_guard (capacity_key)
  SELECT 1 WHERE NOT EXISTS (
    SELECT 1 FROM auth_rate_limit_capacity_guard WHERE capacity_key = 1
  );
