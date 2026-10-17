-- Historical audit artifact. Current pre-production installations use db/schema.sql directly.
-- Apply with a database administrator before starting the audited server.
-- Contains no application secrets or user data. Safe to run more than once.
CREATE TABLE IF NOT EXISTS oidc_operational_lock (
    name varchar(50) NOT NULL,
    PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
INSERT IGNORE INTO oidc_operational_lock (name) VALUES ('signing_keys');
