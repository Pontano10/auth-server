-- Preserve the legacy app-code audience only until an administrator explicitly manages a client's
-- audience assignments. An empty assignment set after that point means the client has no audience.
ALTER TABLE oidc_client
  ADD COLUMN IF NOT EXISTS audience_policy_configured boolean DEFAULT false NOT NULL;

UPDATE oidc_client c
SET audience_policy_configured = true
WHERE EXISTS (
  SELECT 1
  FROM oidc_client_audience ca
  WHERE ca.client_id = c.client_id
);
