-- Índices para las claves ajenas que no tenían ninguno que empezara por su columna. Sin ellos,
-- borrar un cliente, un usuario, un rol, una aplicación o una definición de atributo recorre
-- entera la tabla hija para comprobar (o propagar) la referencia, y las consultas «grupos de
-- este usuario» o «concesiones de este cliente» no pueden usar índice.
CREATE INDEX IF NOT EXISTS ix_authorization_grant_client ON oidc_authorization_grant (client_id);
CREATE INDEX IF NOT EXISTS ix_client_assertion_replay_client ON oidc_client_assertion_replay (client_id);
CREATE INDEX IF NOT EXISTS ix_client_attribute_def ON oidc_client_attribute (def_id);
CREATE INDEX IF NOT EXISTS ix_group_admin_user ON oidc_group_admin (user_id);
CREATE INDEX IF NOT EXISTS ix_group_attribute_def ON oidc_group_attribute (def_id);
CREATE INDEX IF NOT EXISTS ix_group_member_user ON oidc_group_member (user_id);
CREATE INDEX IF NOT EXISTS ix_group_role_role ON oidc_group_role (role_id);
CREATE INDEX IF NOT EXISTS ix_idp_app_app ON oidc_idp_app (app_code);
CREATE INDEX IF NOT EXISTS ix_par_client ON oidc_pushed_authorization_request (client_id);
CREATE INDEX IF NOT EXISTS ix_user_attribute_def ON oidc_user_attribute (def_id);
