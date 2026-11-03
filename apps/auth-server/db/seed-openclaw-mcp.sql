-- Registro previo del cliente OAuth MCP de OpenClaw para ConsGest.
-- Reejecutable: completa relaciones ausentes y falla ante registros incompatibles.
-- El documento CIMD es la fuente pública de metadatos; la política del cliente vive aquí.
DO $seed_openclaw_mcp$
DECLARE
  v_app_id bigint;
  v_aud_app_id bigint;
  v_aud_id bigint;
  v_client oidc_client%ROWTYPE;
  v_resource_client oidc_client%ROWTYPE;
  v_client_exists boolean;
  v_resource_client_id constant varchar(100) := 'consbonela-gestion';
  v_client_id constant varchar(100) := 'https://openclaw.construk.es/oauth/mcp-client.json';
  v_audience constant varchar(255) := 'https://gestion.construk.es/mcp';
  v_redirect constant varchar(512) := 'https://openclaw.construk.es/oauth/mcp/callback';
  v_scopes constant text[] := ARRAY['openid', 'mcp.read', 'mcp.capture', 'offline_access'];
  v_grants constant text[] := ARRAY['authorization_code', 'refresh_token'];
BEGIN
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

  -- ConsGest usa este cliente confidencial al introspectar tokens emitidos a OpenClaw.
  -- Auth solo permite introspeccionar tokens de otra aplicación si el cliente técnico tiene
  -- asignada la audiencia del recurso.
  SELECT * INTO v_resource_client
    FROM oidc_client
    WHERE client_id = v_resource_client_id
    FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'No existe el cliente técnico de ConsGest para introspección';
  END IF;
  IF v_resource_client.app_id IS DISTINCT FROM v_app_id
      OR v_resource_client.confidential IS DISTINCT FROM true
      OR v_resource_client.token_endpoint_auth_method IS DISTINCT FROM 'client_secret_basic' THEN
    RAISE EXCEPTION 'El cliente técnico de ConsGest tiene una política OAuth incompatible';
  END IF;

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
  INSERT INTO oidc_client_audience (client_id, aud_id)
    VALUES (v_resource_client_id, v_aud_id)
    ON CONFLICT (client_id, aud_id) DO NOTHING;
END
$seed_openclaw_mcp$;
