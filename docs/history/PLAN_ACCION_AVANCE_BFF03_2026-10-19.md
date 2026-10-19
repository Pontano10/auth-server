# Avance BFF-03: portal-admin a través del BFF

Fecha: **19 de octubre de 2026**. Estado: **BFF-03 completada**.

## Entrega

- **portal-admin #14**: el portal ya no maneja tokens. `AuthService` lee la sesión de
  `GET {bff}/session`, el login va a `{bff}/login` (con `prompt=login&max_age=0` para la
  reautenticación) y el logout es `POST {bff}/logout` con `X-CSRF-Token`, siguiendo la URL de
  end-session devuelta solo si es del mismo origen. El interceptor envía la cookie a `{bff}/api/**`
  y añade el token CSRF en escrituras; ya no hay `Authorization` en el navegador. Se retiran
  `oidc-session`, `session-storage`, la ruta de callback y la dependencia `oauth4webapi`.
  La configuración (`portalPath`, `bffBase`, `apiBase`) se deriva del `base href` y rechaza
  orígenes ajenos. El mock de pruebas emula el BFF y la suite de navegador incluye un bloque de
  contrato con el BFF.
- **auth-e2e #13**: el seed registra el cliente confidencial `portal-admin-bff` y exporta
  `BFF_PORTAL_ADMIN_CLIENT_SECRET` y `BFF_PORTAL_ADMIN_ORIGIN`.
- **auth-e2e #14**: la matriz `versions.yml` pasa a auth-server `main` 51184d9 (BFF completo);
  con la imagen anterior (paso 3) faltaban proxy y logout.

e2e de portal-admin #14 en verde contra auth-server `main`.

## Pendiente

- La sesión del BFF no trae `preferred_username`, así que el portal muestra «Usuario»; leer
  userinfo en el callback.
- BFF-04: URI de back-channel en el seed de e2e y regresiones de logout, callbacks y carreras.
- Retirar el cliente `portal-admin-spa`.
