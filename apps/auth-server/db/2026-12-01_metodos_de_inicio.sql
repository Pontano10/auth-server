-- Métodos de inicio de sesión por ámbito (global, aplicación, cliente) y método por defecto.
-- Idempotente y compatible con la versión anterior: solo añade. Sin filas, todo sigue igual:
-- contraseña y passkey ofrecidas, el código por correo con su interruptor de siempre
-- (oidc_global_security_policy.email_login_enabled y oidc_email_login_override) y cada proveedor
-- externo en las aplicaciones de oidc_idp_app.
CREATE TABLE IF NOT EXISTS oidc_login_method_policy (
  scope_key varchar(140) NOT NULL,
  methods_on varchar(2000),
  methods_off varchar(2000),
  default_method varchar(60),
  updated_at timestamp(6) with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
  CONSTRAINT pk_oidc_login_method_policy PRIMARY KEY (scope_key)
);
COMMENT ON TABLE oidc_login_method_policy IS 'Métodos de inicio de sesión por ámbito (global, app:CODE, client:ID): activados, desactivados y por defecto. Vacío = hereda';

