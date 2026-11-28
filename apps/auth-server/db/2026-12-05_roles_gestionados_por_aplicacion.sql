-- P2.27: las aplicaciones gestionan su catálogo de roles por la API de máquina.
-- Aditiva: la versión anterior ignora ambas columnas (el rollback «volver» sigue funcionando).
ALTER TABLE oidc_role ADD COLUMN IF NOT EXISTS description varchar(255);
-- Eventos de roles por webhook: apagados por defecto para no sorprender a receptores existentes.
ALTER TABLE oidc_app_webhook ADD COLUMN IF NOT EXISTS role_events boolean DEFAULT false NOT NULL;
