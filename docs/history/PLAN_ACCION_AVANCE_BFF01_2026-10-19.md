# Avance BFF-01: diseño de la sesión RP y el cliente backend del portal

Fecha: **19 de octubre de 2026**. Estado: **BFF-01 completada** (diseño; sin cambios de código).

## Entrega

- [ADR 0018](../adr/0018-bff-portal-sesion-rp.md): el portal pasa a ser un RP con BFF que custodia
  access/refresh en servidor y mantiene una sesión RP separada de la SSO del OP.
- Ubicación: módulo RP separado dentro de auth-server en `/auth-server/bff/portal-admin/**`,
  que habla con el OP solo por HTTP. portal-admin no tiene runtime de servidor (imagen nginx
  con estáticos) y la pasarela de auth-e2e ya envía `/auth-server/` a auth-server.
- Cliente confidencial `portal-admin-bff`: Code+PKCE S256, `client_secret_basic` con secreto por
  entorno, issuer explícito, redirect y post-logout exactos, back-channel logout con `sid`,
  scopes `openid profile email offline_access` y audiencia única `GLOBAL_ADMIN`.
- Cookie `__Host-portal-admin-session` (`Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`), rotada
  en login y step-up; transacción `__Host-portal-admin-tx` (`Lax`, 10 minutos).
- Rutas `login`, `callback`, `session`, `logout`, `backchannel-logout` y proxy `/api/**` con
  destino fijo `{issuer}/admin/**`, allowlist de métodos y cabeceras y normalización de rutas.
- CSRF por cabecera ligada a la sesión más `Origin`; refresh single-flight por sesión; step-up
  de ADR 0017 a través del BFF sin cambiar el contrato del servidor.
- Cambios previstos en auth-server: nueva cadena en `SecurityConfig` y propiedades
  `bff.portal-admin.*`; `db/schema.sql` no cambia. Desglose de BFF-02/03/04 en el ADR.
- Plan: la referencia "RFC 10017" del apartado 11 se sustituye por el borrador del IETF
  *OAuth 2.0 for Browser-Based Applications* (observación 9 del apartado 12).

## Pendiente

- Confirmar con el propietario la ubicación en auth-server y la vida de sesión (30 minutos de
  inactividad, 8 horas absoluta).
- Implementación y regresiones en BFF-02, BFF-03 y BFF-04.
