-- Registro previo del cliente OAuth MCP de OpenClaw para ConsGest.
-- Reejecutable: completa relaciones ausentes y falla ante registros incompatibles.
-- El documento CIMD es la fuente pública de metadatos; la política del cliente vive aquí.
--
-- Uso (el hash Argon2id del secreto se genera con ArgonTool y nunca se guarda en Git):
--   psql -v ON_ERROR_STOP=1 -d auth -v rs_secret_hash="$HASH" -f seed-openclaw-mcp.sql
--
-- Roles separados (RFC 7662): `consbonela-gestion` es el cliente del login web y conserva
-- una sola audiencia (CONSGEST); sin `resource`, auth-server rechaza con invalid_target a los
-- clientes con varias. La introspección del MCP la hace el cliente confidencial dedicado
-- `consbonela-gestion-mcp-rs`, que solo tiene la audiencia del recurso MCP. Auth solo
-- permite introspeccionar tokens de otra aplicación si el cliente que llama tiene asignada
-- la audiencia del token.
\if :{?rs_secret_hash}
\else
  \echo 'Falta -v rs_secret_hash=<hash Argon2id del secreto del cliente de introspección>'
  \quit
\endif
SELECT set_config('seed.rs_secret_hash', :'rs_secret_hash', false) IS NOT NULL AS hash_recibido;

DO $seed_openclaw_mcp$
DECLARE
  v_app_id bigint;
  v_aud_app_id bigint;
  v_aud_id bigint;
  v_client oidc_client%ROWTYPE;
  v_login_client oidc_client%ROWTYPE;
  v_rs_client oidc_client%ROWTYPE;
  v_client_exists boolean;
  v_rs_secret_hash text := current_setting('seed.rs_secret_hash', true);
  v_login_client_id constant varchar(100) := 'consbonela-gestion';
  v_rs_client_id constant varchar(100) := 'consbonela-gestion-mcp-rs';
  v_client_id constant varchar(100) := 'https://openclaw.construk.es/oauth/mcp-client.json';
  v_audience constant varchar(255) := 'https://gestion.construk.es/mcp';
  v_redirect constant varchar(512) := 'https://openclaw.construk.es/oauth/mcp/callback';
  v_scopes constant text[] := ARRAY['openid', 'mcp.read', 'mcp.capture', 'offline_access'];
  v_grants constant text[] := ARRAY['authorization_code', 'refresh_token'];
BEGIN
  IF v_rs_secret_hash IS NULL OR v_rs_secret_hash NOT LIKE '$argon2id$%' THEN
    RAISE EXCEPTION 'rs_secret_hash debe ser un hash Argon2id válido';
  END IF;

  SELECT id INTO v_app_id
    FROM oidc_app
    WHERE code = 'CONSGEST'
    FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'No existe la aplicación OIDC CONSGEST';
  END IF;

  INSERT INTO oidc_aud (app_id, aud, description)
    VALUES (v_app_id, v_audience, 'ConsGest MCP')
    ON CONFLICT (aud) DO NOTHING;
  SELECT id, app_id INTO v_aud_id, v_aud_app_id
    FROM oidc_aud
    WHERE aud = v_audience;
  IF NOT FOUND OR v_aud_app_id IS DISTINCT FROM v_app_id THEN
    RAISE EXCEPTION 'El audience MCP ya existe asociado a otra aplicación';
  END IF;

  -- Cliente del login web: confidencial, de la aplicación CONSGEST y sin la audiencia MCP.
  SELECT * INTO v_login_client
    FROM oidc_client
    WHERE client_id = v_login_client_id
    FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'No existe el cliente del login web de ConsGest';
  END IF;
  IF v_login_client.app_id IS DISTINCT FROM v_app_id
      OR v_login_client.confidential IS DISTINCT FROM true
      OR v_login_client.token_endpoint_auth_method IS DISTINCT FROM 'client_secret_basic' THEN
    RAISE EXCEPTION 'El cliente del login web de ConsGest tiene una política OAuth incompatible';
  END IF;
  -- Retira la asignación heredada: con varias audiencias el login sin resource da invalid_target.
  DELETE FROM oidc_client_audience
    WHERE client_id = v_login_client_id AND aud_id = v_aud_id;

  -- Cliente confidencial dedicado a la introspección del recurso MCP (sin grants, scopes ni redirects).
  SELECT * INTO v_rs_client
    FROM oidc_client
    WHERE client_id = v_rs_client_id
    FOR UPDATE;
  IF NOT FOUND THEN
    INSERT INTO oidc_client (
      client_id, client_secret_hash, token_endpoint_auth_method,
      token_endpoint_auth_signing_alg, client_jwks,
      require_pkce, confidential, access_token_ttl, id_token_ttl, refresh_token_ttl,
      require_mfa, mfa_method, app_id, backchannel_logout_session_required,
      access_token_format, id_token_signed_response_alg, subject_type,
      sector_identifier_uri, subject_identifier_issued
    ) VALUES (
      v_rs_client_id, v_rs_secret_hash, 'client_secret_basic',
      'RS256', NULL,
      false, true, 300, 300, 300,
      false, NULL, v_app_id, false,
      'INHERIT', 'RS256', 'PUBLIC',
      NULL, false
    );
    SELECT * INTO v_rs_client FROM oidc_client WHERE client_id = v_rs_client_id;
  END IF;
  IF v_rs_client.app_id IS DISTINCT FROM v_app_id
      OR v_rs_client.confidential IS DISTINCT FROM true
      OR v_rs_client.token_endpoint_auth_method IS DISTINCT FROM 'client_secret_basic'
      OR v_rs_client.client_secret_hash IS NULL
      OR v_rs_client.client_jwks IS NOT NULL THEN
    RAISE EXCEPTION 'El cliente de introspección MCP ya existe con una política OAuth incompatible';
  END IF;
  IF EXISTS (SELECT 1 FROM oidc_client_grant WHERE client_id = v_rs_client_id)
      OR EXISTS (SELECT 1 FROM oidc_client_redirect_uri WHERE client_id = v_rs_client_id)
      OR EXISTS (SELECT 1 FROM oidc_client_scope WHERE client_id = v_rs_client_id)
      OR EXISTS (
        SELECT 1 FROM oidc_client_audience
        WHERE client_id = v_rs_client_id AND aud_id <> v_aud_id
      ) THEN
    RAISE EXCEPTION 'El cliente de introspección MCP tiene grants, redirects, scopes o audiences adicionales';
  END IF;
  INSERT INTO oidc_client_audience (client_id, aud_id)
    VALUES (v_rs_client_id, v_aud_id)
    ON CONFLICT (client_id, aud_id) DO NOTHING;

  -- Cliente público de OpenClaw.
  SELECT * INTO v_client
    FROM oidc_client
    WHERE client_id = v_client_id
    FOR UPDATE;
  v_client_exists := FOUND;

  IF NOT v_client_exists THEN
    INSERT INTO oidc_client (
      client_id, client_secret_hash, token_endpoint_auth_method,
      token_endpoint_auth_signing_alg, client_jwks,
      require_pkce, confidential, access_token_ttl, id_token_ttl, refresh_token_ttl,
      require_mfa, mfa_method, app_id, backchannel_logout_session_required,
      access_token_format, id_token_signed_response_alg, subject_type,
      sector_identifier_uri, subject_identifier_issued
    ) VALUES (
      v_client_id, NULL, 'none', 'RS256', NULL,
      true, false, 900, 900, 2592000,
      false, NULL, v_app_id, false,
      'INHERIT', 'RS256', 'PUBLIC',
      NULL, false
    );
    SELECT * INTO v_client FROM oidc_client WHERE client_id = v_client_id;
  END IF;

  IF v_client.app_id IS DISTINCT FROM v_app_id
      OR v_client.confidential IS DISTINCT FROM false
      OR v_client.require_pkce IS DISTINCT FROM true
      OR v_client.client_secret_hash IS NOT NULL
      OR v_client.client_jwks IS NOT NULL
      OR v_client.token_endpoint_auth_method IS DISTINCT FROM 'none'
      OR v_client.require_mfa IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'El cliente OpenClaw ya existe con una política OAuth incompatible';
  END IF;

  IF EXISTS (
      SELECT 1 FROM oidc_client_scope
      WHERE client_id = v_client_id AND NOT (scope = ANY (v_scopes))
    ) OR EXISTS (
      SELECT 1 FROM oidc_client_grant
      WHERE client_id = v_client_id AND NOT (grant_type = ANY (v_grants))
    ) OR EXISTS (
      SELECT 1 FROM oidc_client_redirect_uri
      WHERE client_id = v_client_id AND uri <> v_redirect
    ) OR EXISTS (
      SELECT 1 FROM oidc_client_audience
      WHERE client_id = v_client_id AND aud_id <> v_aud_id
    ) THEN
    RAISE EXCEPTION 'El cliente OpenClaw tiene scopes, grants, redirect URIs o audiences adicionales';
  END IF;

  INSERT INTO oidc_client_scope (id, client_id, scope)
    SELECT gen_random_uuid()::text, v_client_id, required.scope
    FROM unnest(v_scopes) AS required(scope)
    WHERE NOT EXISTS (
      SELECT 1 FROM oidc_client_scope present
      WHERE present.client_id = v_client_id AND present.scope = required.scope
    );
  INSERT INTO oidc_client_grant (id, client_id, grant_type)
    SELECT gen_random_uuid()::text, v_client_id, required.grant_type
    FROM unnest(v_grants) AS required(grant_type)
    WHERE NOT EXISTS (
      SELECT 1 FROM oidc_client_grant present
      WHERE present.client_id = v_client_id AND present.grant_type = required.grant_type
    );
  INSERT INTO oidc_client_redirect_uri (id, client_id, uri)
    SELECT gen_random_uuid()::text, v_client_id, v_redirect
    WHERE NOT EXISTS (
      SELECT 1 FROM oidc_client_redirect_uri
      WHERE client_id = v_client_id AND uri = v_redirect
    );
  INSERT INTO oidc_client_audience (client_id, aud_id)
    VALUES (v_client_id, v_aud_id)
    ON CONFLICT (client_id, aud_id) DO NOTHING;
END
$seed_openclaw_mcp$;
