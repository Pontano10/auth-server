-- MFA unificado: política de segundo factor por ámbito (global, aplicación, cliente) y por rol.
-- Idempotente y compatible con la versión anterior: solo añade una tabla y copia en ella los
-- valores que ya existían; las columnas antiguas siguen escritas (espejo) para que `volver` funcione.
CREATE TABLE IF NOT EXISTS oidc_mfa_policy (
  scope_key varchar(140) NOT NULL,
  require_mfa boolean,
  methods_on varchar(300),
  methods_off varchar(300),
  min_level integer,
  factors integer,
  updated_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  CONSTRAINT pk_oidc_mfa_policy PRIMARY KEY (scope_key),
  CONSTRAINT ck_oidc_mfa_policy_level CHECK (min_level IS NULL OR min_level BETWEEN 1 AND 3),
  CONSTRAINT ck_oidc_mfa_policy_factors CHECK (factors IS NULL OR factors BETWEEN 1 AND 3)
);
COMMENT ON TABLE oidc_mfa_policy IS 'Política de MFA por ámbito (global, app:CODE, client:ID) y por rol (role:...). Vacío = hereda';

-- «Exigir MFA» de cada aplicación que ya tenía límites propios.
INSERT INTO oidc_mfa_policy (scope_key, require_mfa)
SELECT 'app:' || a.code, p.require_mfa
FROM oidc_security_policy p JOIN oidc_app a ON a.id = p.app_id
ON CONFLICT (scope_key) DO NOTHING;

-- «Exigir MFA» de cada cliente: la política del cliente o, si no tiene, su interruptor antiguo.
INSERT INTO oidc_mfa_policy (scope_key, require_mfa)
SELECT 'client:' || c.client_id,
       COALESCE(p.require_mfa, CASE WHEN c.require_mfa THEN true END)
FROM oidc_client c LEFT JOIN oidc_client_security_policy p ON p.client_id = c.client_id
WHERE p.require_mfa IS NOT NULL OR c.require_mfa
ON CONFLICT (scope_key) DO NOTHING;

-- Método fijado en el cliente: pasa a ser «solo ese método» (los demás, apagados). El correo
-- conserva su propio interruptor (oidc_email_mfa_override) y no restringe los demás métodos.
INSERT INTO oidc_mfa_policy (scope_key, methods_on, methods_off)
SELECT 'client:' || c.client_id,
       CASE upper(c.mfa_method)
         WHEN 'WEBAUTHN' THEN 'WEBAUTHN_PLATFORM,WEBAUTHN_KEY'
         ELSE upper(c.mfa_method) END,
       CASE upper(c.mfa_method)
         WHEN 'WEBAUTHN' THEN 'COORDINATE_CARD,TOTP'
         WHEN 'TOTP' THEN 'COORDINATE_CARD,WEBAUTHN_PLATFORM,WEBAUTHN_KEY'
         WHEN 'COORDINATE_CARD' THEN 'TOTP,WEBAUTHN_PLATFORM,WEBAUTHN_KEY' END
FROM oidc_client c
WHERE upper(c.mfa_method) IN ('WEBAUTHN', 'TOTP', 'COORDINATE_CARD')
ON CONFLICT (scope_key) DO UPDATE SET methods_on = EXCLUDED.methods_on, methods_off = EXCLUDED.methods_off
WHERE oidc_mfa_policy.methods_on IS NULL AND oidc_mfa_policy.methods_off IS NULL;

-- Con un método fijado distinto del correo, el correo tampoco valía en ese cliente: se apaga allí.
INSERT INTO oidc_email_mfa_override (scope_key, enabled)
SELECT 'client:' || c.client_id, false
FROM oidc_client c
WHERE upper(c.mfa_method) IN ('WEBAUTHN', 'TOTP', 'COORDINATE_CARD')
ON CONFLICT (scope_key) DO NOTHING;
