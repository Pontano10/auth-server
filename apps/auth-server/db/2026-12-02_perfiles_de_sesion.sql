-- Perfiles de sesión: inicio único, sesión de la aplicación (token de refresco) y token de acceso
-- en un mismo ajuste por ámbito (global, aplicación, cliente). Idempotente y compatible con la
-- versión anterior: solo añade columnas que admiten null.
--  - app_max_seconds / app_idle_seconds: duración máxima e inactividad de la sesión de la
--    aplicación. 0 = «igual que el inicio único». null = se hereda del nivel superior.
--  - access_seconds: duración del token de acceso (el token de identidad dura lo mismo).
--  - oidc_client.token_lifetimes_inherited: false (los clientes que ya existen) conserva sus
--    columnas access_token_ttl, id_token_ttl y refresh_token_ttl («Personalizado»); true usa el
--    perfil heredado. La versión anterior ignora estas columnas y sigue usando las del cliente.
ALTER TABLE oidc_session_security ADD COLUMN IF NOT EXISTS app_max_seconds integer;
ALTER TABLE oidc_session_security ADD COLUMN IF NOT EXISTS app_idle_seconds integer;
ALTER TABLE oidc_session_security ADD COLUMN IF NOT EXISTS access_seconds integer;
ALTER TABLE oidc_client ADD COLUMN IF NOT EXISTS token_lifetimes_inherited boolean DEFAULT false NOT NULL;

ALTER TABLE oidc_session_security DROP CONSTRAINT IF EXISTS ck_oidc_session_security_app_max;
ALTER TABLE oidc_session_security ADD CONSTRAINT ck_oidc_session_security_app_max CHECK (app_max_seconds IS NULL OR app_max_seconds = 0 OR app_max_seconds BETWEEN 60 AND 7776000);
ALTER TABLE oidc_session_security DROP CONSTRAINT IF EXISTS ck_oidc_session_security_app_idle;
ALTER TABLE oidc_session_security ADD CONSTRAINT ck_oidc_session_security_app_idle CHECK (app_idle_seconds IS NULL OR app_idle_seconds = 0 OR app_idle_seconds BETWEEN 60 AND 7776000);
ALTER TABLE oidc_session_security DROP CONSTRAINT IF EXISTS ck_oidc_session_security_access;
ALTER TABLE oidc_session_security ADD CONSTRAINT ck_oidc_session_security_access CHECK (access_seconds IS NULL OR access_seconds BETWEEN 60 AND 86400);

COMMENT ON COLUMN oidc_session_security.app_max_seconds IS 'Sesión de la aplicación (refresco): duración máxima; 0 = igual que el inicio único';
COMMENT ON COLUMN oidc_session_security.app_idle_seconds IS 'Sesión de la aplicación (refresco): inactividad; 0 = igual que el inicio único';
COMMENT ON COLUMN oidc_session_security.access_seconds IS 'Duración del token de acceso y del token de identidad';
COMMENT ON COLUMN oidc_client.token_lifetimes_inherited IS 'true: duraciones del perfil de sesión heredado; false: columnas *_token_ttl del cliente';
