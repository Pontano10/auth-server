-- Disaster-recovery guard: run after restoring the auth database and before
-- starting auth-server. This deliberately requires every user to authenticate
-- again and invalidates every one-time authentication artifact in the snapshot.
-- Do not run this against a live database as routine maintenance.
\set ON_ERROR_STOP on

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '2min';

UPDATE oidc_op_session
   SET revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP),
       revocation_reason = COALESCE(revocation_reason, 'RESTORE_INVALIDATION'),
       version = version + 1
 WHERE revoked_at IS NULL;

UPDATE oidc_authorization_grant
   SET revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP),
       revocation_reason = COALESCE(revocation_reason, 'RESTORE_INVALIDATION'),
       version = version + 1
 WHERE revoked_at IS NULL;

UPDATE oidc_token_family
   SET revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP),
       revocation_reason = COALESCE(revocation_reason, 'RESTORE_INVALIDATION'),
       version = version + 1
 WHERE revoked_at IS NULL;

UPDATE oidc_token SET revoked = TRUE WHERE revoked = FALSE;
UPDATE oidc_auth_code SET used = TRUE WHERE used = FALSE;

UPDATE identity_notification
   SET cancelled_at = COALESCE(cancelled_at, CURRENT_TIMESTAMP)
 WHERE consumed_at IS NULL AND cancelled_at IS NULL;

UPDATE oidc_factor_recovery_code
   SET consumed_at = COALESCE(consumed_at, CURRENT_TIMESTAMP)
 WHERE consumed_at IS NULL;

UPDATE oidc_factor_recovery_approval
   SET consumed_at = COALESCE(consumed_at, CURRENT_TIMESTAMP)
 WHERE consumed_at IS NULL;

UPDATE oidc_passkey_challenge
   SET consumed_at = COALESCE(consumed_at, CURRENT_TIMESTAMP)
 WHERE consumed_at IS NULL;

UPDATE oidc_user
   SET security_epoch = security_epoch + 1,
       security_epoch_changed_at = CURRENT_TIMESTAMP;

-- CLU-01 state has to be discarded after restore as well. A snapshot must never revive
-- browser cookies, BFF refresh tokens, pending OAuth callbacks or old rate-limit windows.
DELETE FROM SPRING_SESSION;
DELETE FROM auth_bff_session;
DELETE FROM auth_bff_login_transaction;
DELETE FROM auth_rate_limit_bucket;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM oidc_op_session WHERE revoked_at IS NULL) THEN
    RAISE EXCEPTION 'restore guard left an active OP session';
  END IF;
  IF EXISTS (SELECT 1 FROM oidc_authorization_grant WHERE revoked_at IS NULL) THEN
    RAISE EXCEPTION 'restore guard left an active authorization grant';
  END IF;
  IF EXISTS (SELECT 1 FROM oidc_token_family WHERE revoked_at IS NULL) THEN
    RAISE EXCEPTION 'restore guard left an active token family';
  END IF;
  IF EXISTS (SELECT 1 FROM oidc_token WHERE revoked = FALSE) THEN
    RAISE EXCEPTION 'restore guard left an active token';
  END IF;
  IF EXISTS (SELECT 1 FROM oidc_auth_code WHERE used = FALSE) THEN
    RAISE EXCEPTION 'restore guard left an unused authorization code';
  END IF;
  IF EXISTS (SELECT 1 FROM identity_notification
              WHERE consumed_at IS NULL AND cancelled_at IS NULL) THEN
    RAISE EXCEPTION 'restore guard left an active identity notification';
  END IF;
  IF EXISTS (SELECT 1 FROM oidc_factor_recovery_code WHERE consumed_at IS NULL) THEN
    RAISE EXCEPTION 'restore guard left an unused factor recovery code';
  END IF;
  IF EXISTS (SELECT 1 FROM oidc_factor_recovery_approval WHERE consumed_at IS NULL) THEN
    RAISE EXCEPTION 'restore guard left a pending factor recovery approval';
  END IF;
  IF EXISTS (SELECT 1 FROM oidc_passkey_challenge WHERE consumed_at IS NULL) THEN
    RAISE EXCEPTION 'restore guard left an unused passkey challenge';
  END IF;
  IF EXISTS (SELECT 1 FROM SPRING_SESSION) THEN
    RAISE EXCEPTION 'restore guard left browser sessions';
  END IF;
  IF EXISTS (SELECT 1 FROM auth_bff_session) THEN
    RAISE EXCEPTION 'restore guard left BFF sessions';
  END IF;
  IF EXISTS (SELECT 1 FROM auth_bff_login_transaction) THEN
    RAISE EXCEPTION 'restore guard left BFF login transactions';
  END IF;
END
$$;

COMMIT;
