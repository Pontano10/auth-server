# Avance BFF-02: login, sesión y proxy del BFF del portal

Fecha: **19 de octubre de 2026**. Estado: **BFF-02 completada** (auth-server; el portal aún no lo usa).

## Entrega

Módulo `es.construk.authserver.bff` en `/auth-server/bff/portal-admin/**`, según el
[ADR 0018](../adr/0018-bff-portal-sesion-rp.md), en cinco PR:

1. **#19** Propiedades `bff.portal-admin.*` (el módulo solo se activa con secreto), cadena de
   seguridad propia sin estado y cliente `portal-admin-bff` en `PortalE2eServer`.
2. **#20** `BffSessionStore` en memoria (claves por resumen, rotación, purga, borrado por `sid` y
   `sub`), cookies `__Host-` y `GET /session`.
3. **#21** `/login` y `/callback`: cliente OIDC sobre Nimbus con discovery verificado, state,
   nonce, PKCE S256, `iss`, validación del ID token, step-up y fijación de sesión.
4. **#22** Proxy `/api/**` con destino fijo `{issuer}/admin/**`, allowlist de cabeceras, límite de
   cuerpo, CSRF por cabecera más mismo origen y refresh single-flight por sesión.
5. **#23** `POST /logout` (revoca el refresh y devuelve la URL de end-session) y
   `POST /backchannel-logout` (logout token completo, caché de `jti` contra repetición, cierre por
   `sid` o por `sub`); un login sobre una sesión previa revoca su refresh.

Correcciones de CI de paso: arranque de PostgreSQL por TCP, tiempos del fixture de navegador,
condición de carrera del cliente back-channel y límite global de la suite de navegador.

## Pendiente

- BFF-03: adaptar portal-admin y retirar el bearer en el navegador.
- BFF-04: registrar `portal-admin-bff` en el seed de auth-e2e y regresiones de extremo a extremo.
- El almacén de sesiones es por nodo; compartirlo queda para CLU-01.
