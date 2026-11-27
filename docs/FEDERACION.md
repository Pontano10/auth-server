# Entrar con un proveedor externo (federación OIDC, P2.9)

El servidor puede actuar como cliente de un proveedor OpenID Connect externo (Google, Microsoft Entra, un IdP de empresa). Diseño y decisiones en [plan/FEDERACION_Y_SCIM.md](plan/FEDERACION_Y_SCIM.md). SAML está fuera del alcance inicial por decisión de seguridad; solo se reconsiderará por necesidad concreta y autorización de Cons. SCIM (P2.10) sigue pendiente y es una capacidad distinta del login federado.

## Configurar un proveedor (superadministrador)

API (`/admin/superadmin/identity-providers`, con la confirmación reforzada de los demás cambios globales):

- `GET` lista los proveedores (el secreto nunca se devuelve).
- `PUT /{slug}` crea o actualiza: `{name, issuer, clientId, clientSecret, scopes, enabled, appCodes, trustedEmail, autoDomains}`. `issuer` es una URL https sin parámetros; `scopes` debe incluir `openid` (por defecto `openid email`); `clientSecret` es obligatorio al crear y, si se omite al actualizar, se conserva. `appCodes` son las aplicaciones cuya pantalla de login muestra el botón.
- `DELETE /{slug}` lo borra junto con sus vínculos.

En el proveedor externo hay que registrar como URL de retorno la que devuelve `callbackUri` (`{issuer}/login/federated/callback`). El secreto se guarda cifrado como el resto de secretos. Se gestiona desde el portal, en «Proveedores» (solo superadministradores; pide reautenticación), o por la API.

## Cómo entra una persona

1. Una sola vez, con la sesión que ya tiene (contraseña, passkey…), abre `/linked-accounts.html`, pulsa «Vincular» en el proveedor y se identifica allí. Pide un inicio de sesión de menos de 15 minutos.
2. En el login de una aplicación a la que se asocie el proveedor aparece «Entrar con …». El flujo es `authorization_code` con PKCE, `state` y `nonce` ligados al navegador, de un solo uso y 10 minutos.
3. Si la cuenta externa está vinculada, entra; si no, se le dice solo que no se ha podido entrar con ese proveedor.

## Reglas de seguridad

- Se valida el ID token completo: firma (RS256 o ES256 con las claves del proveedor), emisor, audiencia (y `azp` si hay varias), caducidad, `nonce` y `sub`. Las llamadas salen solo a direcciones públicas por https, sin redirecciones, con límite de tamaño y tiempo.
- Por defecto no se vincula por correo ni se crean cuentas: solo vincula quien ya está dentro. Una identidad externa no se puede mover de una cuenta a otra.
- Con `trustedEmail` activado (el administrador se fía del proveedor), el primer acceso con una identidad aún no vinculada se une a la cuenta local que tenga ese correo, **solo si el token trae `email_verified: true`** (booleano) y la cuenta está activa y **no es de administración**. Queda en la auditoría como `IDENTITY_MERGED`. Si no hay cuenta con ese correo y el dominio está en `autoDomains` (lista separada por comas; exige `trustedEmail`), se crea una cuenta nueva con el correo ya verificado y sin contraseña conocida (`IDENTITY_PROVISIONED`). En cualquier otro caso el acceso se rechaza como antes.
- Un proveedor que deje registrarse sin comprobar el correo permitiría apropiarse de cuentas ajenas: activa `trustedEmail` solo para proveedores que verifican el correo (Google con cuentas normales, por ejemplo).
- Quien pasa a ser administrador (rol GLOBAL admin/superadmin o administrador de una aplicación) pierde el acceso por proveedor externo; si tiene cuentas vinculadas, recibe antes un correo bilingüe que se lo explica (y otro cuando deja de serlo y recupera el acceso). Queda en la auditoría como `PRIVILEGE_CHANGE_NOTICE`.
- **Cierre de sesión desde el proveedor** (OIDC Back-Channel Logout 1.0): registra en el proveedor la dirección `POST /login/federated/{slug}/backchannel-logout` (la muestra la pantalla «Proveedores» y el campo `backchannelLogoutUri` de la API). El `logout_token` se verifica como un `id_token` (firma, emisor, audiencia y caducidad), debe ser reciente (±2 min), llevar `jti`, el evento `http://schemas.openid.net/event/backchannel-logout` con valor de objeto JSON, el `sub` y ningún `nonce`. Si hay varias audiencias, `azp` debe identificar este cliente. El perfil actual exige `sub` y no correlaciona un `sid` aislado. Si la identidad está vinculada y esa persona ha entrado alguna vez por ese proveedor, se cierran todas sus sesiones y concesiones (como «cerrar todas las sesiones»); `FEDERATED_LOGOUT` en la auditoría. Un token válido para quien no tiene sesiones locales se acepta y registra como `FEDERATED_LOGOUT_NOOP`; los tokens inválidos responden 400 sin más detalle (`FEDERATED_LOGOUT_REJECTED`). El endpoint no usa cookies ni CSRF y tiene límite de peticiones. Google no lo ofrece; Microsoft Entra y Keycloak sí.
- Segundo factor del proveedor: **nunca cuenta** (decisión de Cons, 2026-11-27). Aunque el id_token traiga `amr` con `mfa`, si la política pide MFA se pide siempre el de este sistema ([MFA.md](MFA.md)). La opción «fiarse del segundo factor» se ha retirado: la API acepta `trusted_mfa` por compatibilidad, pero siempre se guarda como `false`.
- La sesión federada lleva `amr` = `fed`: el segundo factor del proveedor no cuenta como MFA propio; si la política exige MFA, se sigue pidiendo. No vale para cuentas bloqueadas ni para administradores (rol global `admin`/`superadmin` o administrador de aplicación).
- Cerrar sesión aquí no cierra la del proveedor.
- Auditoría: `IDP_CREATED`, `IDP_UPDATED`, `IDP_DELETED`, `IDENTITY_LINKED`, `IDENTITY_UNLINKED`, `FEDERATED_LOGIN_FAILED`, `FEDERATED_LOGOUT`, `FEDERATED_LOGOUT_NOOP` y `FEDERATED_LOGOUT_REJECTED` (estos dos últimos registran el motivo interno). Los vínculos salen en la exportación de datos y se borran con la cuenta.

## Pendiente

La vinculación por correo verificado con `trustedEmail`, el alta por dominios permitidos y el back-channel logout ya están implementados. Falta probar los recorridos con un proveedor OIDC real elegido por Cons (P2.9), incluido el MFA propio obligatorio. No está previsto aceptar el MFA externo ni implementar SAML en el alcance inicial.
