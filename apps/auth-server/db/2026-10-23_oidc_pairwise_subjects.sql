-- OIDC pairwise subject policy and durable subject-to-local-account mappings.
ALTER TABLE oidc_client ADD COLUMN IF NOT EXISTS subject_type varchar(16) DEFAULT 'PUBLIC' NOT NULL;
ALTER TABLE oidc_client ADD COLUMN IF NOT EXISTS sector_identifier_uri varchar(512);
ALTER TABLE oidc_client ADD COLUMN IF NOT EXISTS subject_identifier_issued boolean DEFAULT false NOT NULL;

-- Existing credentials may still contain public subjects. Freeze their subject policy so that
-- an update cannot make new tokens disagree with already issued ID tokens or active sessions.
UPDATE oidc_client c
SET subject_identifier_issued = true
WHERE EXISTS (SELECT 1 FROM oidc_token t WHERE t.client_id = c.client_id)
   OR EXISTS (SELECT 1 FROM oidc_auth_code a WHERE a.client_id = c.client_id)
   OR EXISTS (
     SELECT 1 FROM oidc_op_client_binding b
     WHERE b.client_id = c.client_id AND b.revoked_at IS NULL
   );

-- No user foreign key by design: retain tombstones so subjects are never reassigned.
CREATE TABLE IF NOT EXISTS oidc_pairwise_subject (
  id varchar(36) NOT NULL,
  user_id varchar(64) NOT NULL,
  sector_identifier varchar(253) NOT NULL,
  subject varchar(64) NOT NULL,
  created_at timestamp(6) with time zone NOT NULL,
  CONSTRAINT pk_oidc_pairwise_subject PRIMARY KEY (id),
  CONSTRAINT ux_pairwise_subject_user_sector UNIQUE (user_id, sector_identifier),
  CONSTRAINT ux_pairwise_subject_value_sector UNIQUE (sector_identifier, subject)
);
CREATE INDEX IF NOT EXISTS ix_pairwise_subject_lookup
  ON oidc_pairwise_subject (sector_identifier, subject);
