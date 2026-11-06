-- Límites cliente > aplicación > global con topes globales. Idempotente; schema.sql contiene lo mismo.

-- Límites por ámbito: cliente > aplicación > global; el global fija además los topes (guardarraíles).
ALTER TABLE oidc_security_policy ADD COLUMN IF NOT EXISTS require_mfa boolean DEFAULT false NOT NULL;
ALTER TABLE oidc_global_security_policy ADD COLUMN IF NOT EXISTS guard_attempts_min integer DEFAULT 1 NOT NULL;
ALTER TABLE oidc_global_security_policy ADD COLUMN IF NOT EXISTS guard_attempts_max integer DEFAULT 100 NOT NULL;
ALTER TABLE oidc_global_security_policy ADD COLUMN IF NOT EXISTS guard_lock_minutes_min integer DEFAULT 0 NOT NULL;
ALTER TABLE oidc_global_security_policy ADD COLUMN IF NOT EXISTS guard_lock_minutes_max integer DEFAULT 10080 NOT NULL;
ALTER TABLE oidc_global_security_policy ADD COLUMN IF NOT EXISTS guard_max_age_days_cap integer DEFAULT 0 NOT NULL;
ALTER TABLE oidc_global_security_policy ADD COLUMN IF NOT EXISTS guard_require_mfa boolean DEFAULT false NOT NULL;
CREATE TABLE IF NOT EXISTS oidc_client_security_policy (
  client_id varchar(100) NOT NULL,
  max_pwd_attempts integer,
  max_mfa_attempts integer,
  pwd_max_age_days integer,
  lock_pwd_minutes integer,
  lock_mfa_minutes integer,
  require_mfa boolean,
  created_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  updated_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  CONSTRAINT pk_oidc_client_security_policy PRIMARY KEY (client_id),
  CONSTRAINT fk_client_policy_client FOREIGN KEY (client_id) REFERENCES oidc_client (client_id) ON DELETE CASCADE
);
CREATE OR REPLACE TRIGGER trg_oidc_client_security_policy_updated_at BEFORE UPDATE ON oidc_client_security_policy
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();
