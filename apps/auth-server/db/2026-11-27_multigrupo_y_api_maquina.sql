-- P2.22 multigrupo y P2.23 API de administración por máquina. Solo añade columnas con valores
-- que conservan el comportamiento anterior: la versión previa las ignora (rollback compatible).
-- Idempotente.

-- Modo de grupo del cliente: ALL (todos los grupos en el token, comportamiento anterior),
-- SWITCH (además puede fijar o cambiar el grupo activo con group:<slug> al renovar) y
-- CHOOSE (como SWITCH y, si la persona tiene varios grupos, el login le pide elegir uno).
ALTER TABLE oidc_client ADD COLUMN IF NOT EXISTS group_mode varchar(16) DEFAULT 'ALL' NOT NULL;
ALTER TABLE oidc_client DROP CONSTRAINT IF EXISTS ck_oidc_client_group_mode;
ALTER TABLE oidc_client ADD CONSTRAINT ck_oidc_client_group_mode CHECK (group_mode IN ('ALL', 'SWITCH', 'CHOOSE'));
COMMENT ON COLUMN oidc_client.group_mode IS 'Multigrupo (P2.22): ALL = todos los grupos; SWITCH = grupo activo elegible y cambiable al renovar; CHOOSE = además selector en el login';

-- Aplicación propietaria del grupo: su cliente de máquina puede gestionarlo (P2.23). Nulo = solo
-- personas administradoras, como antes.
ALTER TABLE oidc_group ADD COLUMN IF NOT EXISTS owner_app_id bigint;
ALTER TABLE oidc_group DROP CONSTRAINT IF EXISTS fk_group_owner_app;
ALTER TABLE oidc_group ADD CONSTRAINT fk_group_owner_app FOREIGN KEY (owner_app_id) REFERENCES oidc_app (id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS ix_oidc_group_owner_app ON oidc_group (owner_app_id);
COMMENT ON COLUMN oidc_group.owner_app_id IS 'Aplicación propietaria (P2.23): su cliente de máquina gestiona el grupo; nulo = solo administración humana';
