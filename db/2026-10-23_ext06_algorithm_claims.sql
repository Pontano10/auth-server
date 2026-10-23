-- EXT-06 OIDC ID token algorithm selection and explicit optional claims.
-- Current pre-production deployments apply db/schema.sql directly. This migration is idempotent
-- for installations that advance an existing PostgreSQL database without recreating its schema.
ALTER TABLE oidc_client
  ADD COLUMN IF NOT EXISTS id_token_signed_response_alg varchar(16) DEFAULT 'RS256' NOT NULL;

CREATE TABLE IF NOT EXISTS oidc_client_claim (
  client_id varchar(100) NOT NULL,
  claim varchar(64) NOT NULL,
  CONSTRAINT pk_oidc_client_claim PRIMARY KEY (client_id, claim),
  CONSTRAINT fk_oidc_client_claim_client FOREIGN KEY (client_id)
    REFERENCES oidc_client (client_id) ON DELETE CASCADE
);

ALTER TABLE oidc_auth_code ADD COLUMN IF NOT EXISTS claims_request varchar(2048);
ALTER TABLE oidc_authorization_grant ADD COLUMN IF NOT EXISTS claims_request varchar(2048);
ALTER TABLE oidc_consent ADD COLUMN IF NOT EXISTS claims varchar(512);
