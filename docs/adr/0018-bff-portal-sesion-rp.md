# ADR 0018: BFF del portal y sesión RP

Fecha: 2026-10-19. Estado: aceptado; BFF-02/03/04 implementados y desplegados en staging a 2026-10-22. CLU-01 sustituye los almacenes BFF en memoria por almacenes JDBC cifrados; la validación PostgreSQL de su PR sigue pendiente.

## Contexto

Al iniciar este ADR, portal-admin era una SPA Angular servida como estáticos (nginx en su imagen o
`PortalAdminStaticConfig` en auth-server). Es el cliente público `portal-admin-spa`: hace
Code+PKCE desde el navegador (`src/app/auth/oidc-session.ts`), guarda transacción y tokens en
`sessionStorage`, renueva con refresh desde JavaScript y `auth.interceptor.ts` añade
`Authorization: Bearer` a las llamadas a `/auth-server/admin/**`. La API administrativa
(`SecurityConfig.adminApi`, `@Order(0)`) es un resource server sin estado que introspecta el token
opaco y exige `aud` igual a `oidc.admin-audience` (`GLOBAL_ADMIN`). Cualquier XSS del portal
puede, por tanto, leer y exfiltrar access y refresh tokens administrativos.

El diseño sigue el patrón *Backend for Frontend* del documento del IETF OAuth WG
[OAuth 2.0 for Browser-Based Applications](https://datatracker.ietf.org/doc/draft-ietf-oauth-browser-based-apps/)
y [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html).

## Decisión

### Dónde vive el BFF

Se valoraron tres opciones:

| Opción | Valoración |
| --- | --- |
| Servidor propio en portal-admin (Node/SSR) | portal-admin no tiene runtime de servidor: su imagen es nginx sin privilegios con estáticos. Añadir Node cambia su imagen, CI y operación, y duplica en TypeScript el cliente OIDC, la validación de JWT y la gestión de secretos |
| Componente nuevo (quinto repositorio/imagen) | Máximo aislamiento, pero un despliegue, versión y fila de `versions.yml` más en auth-e2e para un único cliente |
| **Módulo RP dentro de auth-server** | Elegida |

El BFF se implementa como módulo separado dentro de auth-server (paquete
`es.construk.authserver.bff`, coincidiendo con los componentes de BFF-02 en el backlog) y se
sirve en `/auth-server/bff/portal-admin/**`. Motivos: auth-server ya sirve el bundle del portal en
el mismo origen; en auth-e2e la pasarela ya envía `/auth-server/` a auth-server y solo
`/auth-server/portal-admin` a la imagen del portal, así que la ruta elegida no exige cambiar la
pasarela ni la imagen de portal-admin; y se reutilizan Spring Security, Nimbus y la gestión de
secretos existentes.

Para no confundir OP y RP (riesgo del apartado 10 del plan), el módulo se comporta como un RP
externo: habla con el OP **solo por HTTP** (discovery, `/token`, `/jwks`, `/revoke`, `/logout`)
usando el issuer configurado, sin llamar a servicios, repositorios ni a la sesión HTTP del OP.
Tiene su propia cadena de seguridad, cookie, almacén de sesiones y configuración. Así puede
extraerse a un componente propio sin cambiar el contrato si se necesita (por ejemplo, en F8).

### Cliente registrado

Cliente nuevo `portal-admin-bff`, registrado de forma explícita como el resto (API de
administración / seed de despliegue; `db/schema.sql` no siembra clientes y no cambia):

| Campo | Valor |
| --- | --- |
| Tipo | Confidencial (`confidential=true`, `client_secret_hash`), `client_secret_basic` |
| PKCE | Obligatorio, S256 (`require_pkce=true`), además de `state` y `nonce` |
| Issuer | `bff.portal-admin.issuer` explícito, igual a `oidc.issuer`; se compara con discovery e `iss` de cada respuesta. Una URI interna opcional para el back-channel no cambia el issuer validado |
| Redirect URI | Exacta: `https://<origen>/auth-server/bff/portal-admin/callback` |
| Post-logout URI | Exacta: `https://<origen>/auth-server/portal-admin/login` |
| Back-channel logout | `https://<origen>/auth-server/bff/portal-admin/backchannel-logout`, `backchannel_logout_session_required=true` |
| Scopes | `openid profile email offline_access` |
| Audiencia | Una sola: `GLOBAL_ADMIN` (`oidc.admin-audience`) |
| App / formato | App `GLOBAL`; access token `OPAQUE` |

El secreto llega por variable de entorno o fichero montado (`BFF_PORTAL_ADMIN_CLIENT_SECRET`),
nunca en el bundle, `window.portalAdminConfig` ni el repositorio. BFF-03/04 retiraron el cliente
`portal-admin-spa`; el portal usa `portal-admin-bff`. El servidor mantiene los demás clientes
públicos Code+PKCE.

### Sesión RP

La sesión BFF es independiente de la sesión SSO del OP (`JSESSIONID` del OP y `oidc_op_session`):

- Solo se crea en un callback correcto con código canjeado. La cookie SSO del OP nunca
  autoriza la API administrativa: el BFF no lee `JSESSIONID` ni la sesión del OP.
- Guarda en servidor: access token, refresh token, ID token (para `id_token_hint`), `sub`, `sid`
  (binding OP/cliente, ADR 0010), `auth_time`, `amr`, caducidades y token CSRF. El navegador solo
  recibe un identificador aleatorio de 256 bits; en el almacén se indexa por su hash.
- Vida: desde el 27-11-2026 (DA-28), la sesión de la aplicación del perfil del cliente, recibida
  por HTTP en `/token` (`refresh_expires_in`, `refresh_idle_timeout`; extensiones privadas).
  Sin esos campos, inactividad 30 minutos y absoluta 8 horas por entorno, como antes.
  La rotación no alarga el máximo. Si el refresh falla con `invalid_grant`, la sesión se destruye.
  Detalle y compatibilidad en [Seguridad de sesión](../SESSION_SECURITY.md#bff-del-portal-y-transferencia).
- BFF-02 empezó con un almacén en memoria detrás de `BffSessionStore`; CLU-01 añade el almacén JDBC
  compartido y cifrado. Un reinicio obliga a volver a entrar si se usa el perfil local; con el perfil
  desplegable las sesiones sobreviven al reinicio dentro de sus límites de expiración.

### Cookies

| Cookie | Atributos | Uso |
| --- | --- | --- |
| `__Host-portal-admin-session` | `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, sin `Domain`, sin `Max-Age` (cookie de sesión del navegador) | Identificador de sesión RP |
| `__Host-portal-admin-tx` | `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age=600` | Transacción de login (`state`, `nonce`, `code_verifier`, `returnTo` en servidor, referenciados por id) |

El prefijo `__Host-` exige `Path=/`, por eso la cookie llega también al OP del mismo origen; es
`HttpOnly` y el OP la ignora. `Strict` vale para la sesión porque portal y OP comparten sitio;
la de transacción es `Lax` para sobrevivir a la vuelta desde `/authorize` en navegación de
primer nivel aunque el OP esté en otro sitio. En local, `http://localhost` es contexto seguro en
Chromium y Firefox y admite `Secure`; no hay variante sin prefijo.

Rotación: identificador nuevo en cada callback (login y step-up) y en cada renovación de la
concesión que cambie el nivel de autenticación; el anterior se invalida en el acto. Esto cierra
la fijación de sesión: un identificador previo o inyectado nunca se eleva a sesión autenticada.

### Rutas

Bajo `/auth-server/bff/portal-admin`:

| Método y ruta | Comportamiento |
| --- | --- |
| GET `/login?returnTo=&prompt=login&max_age=0` | Crea transacción y redirige a `/authorize`. `returnTo` solo admite rutas relativas bajo `/auth-server/portal-admin/`; `prompt`/`max_age` solo esos valores (step-up) |
| GET `/callback` | Valida transacción, `state`, `iss` (RFC 9207 si está), canjea el código con PKCE y secreto, valida ID token (firma, `iss`, `aud`, `azp`, `nonce`, `exp`, `auth_time`), crea/rota la sesión y redirige a `returnTo`. Errores: redirige al login del portal sin detalle |
| GET `/session` | `{authenticated, sub, preferred_username, name, amr, authTime, expiresAt, csrfToken, limits}` (`limits`: tiempos aplicados y su origen, DA-33); nunca tokens. 200 con `authenticated:false` si no hay sesión |
| POST `/logout` | CSRF. Revoca el refresh en `/revoke`, destruye la sesión, borra cookie y devuelve la URL de `end_session_endpoint` con `id_token_hint` y `post_logout_redirect_uri` registrada |
| POST `/backchannel-logout` | Sin cookie ni CSRF (llamada del OP). Valida el logout token y destruye las sesiones con ese `sid` (o `sub` si no hay `sid`) |
| `*` `/api/{ruta}` | Proxy acotado (abajo) |

`/session` sustituye a la lectura de claims en el navegador y a `/userinfo` desde JavaScript.

### Proxy acotado

- Destino fijo: `{issuer}/admin/{ruta}`. No hay parámetro, cabecera ni configuración por petición
  que cambie host, esquema o prefijo: no es un proxy de destino arbitrario.
- La ruta se normaliza y se rechaza (400) si contiene `..`, `//`, barras o puntos codificados,
  `\`, esquema o autoridad. Métodos: GET, POST, PUT, PATCH, DELETE.
- Cabeceras de entrada permitidas: `Accept`, `Content-Type`, `Accept-Language`. Se descartan
  `Cookie`, `Authorization`, `Host`, `X-Forwarded-*` y el resto. El BFF añade el bearer.
- Salida: estado, cuerpo y `Content-Type`/`Cache-Control`; sin `Set-Cookie` ni redirecciones
  seguidas. Cuerpo limitado (igual que la pasarela, 64 KiB) y timeout de 15 s.
- 401 del OP: un refresh y un reintento solo para métodos seguros; si persiste, se destruye la
  sesión y se responde 401. 403 `reauthentication_required` pasa sin cambios.

### CSRF y origen

Toda petición del BFF que cambia estado (POST/PUT/PATCH/DELETE en `/api/**` y `/logout`) exige
cabecera `X-CSRF-Token` igual al token de la sesión (comparación en tiempo constante) y `Origin`
igual al origen configurado (o `Sec-Fetch-Site: same-origin` si falta `Origin`). La cookie de
sesión `Strict` es una segunda barrera, no la única. El BFF no usa la cookie `XSRF-TOKEN` del OP
ni CORS: el portal llama en el mismo origen.

### Refresh concurrente

Una única renovación en vuelo por sesión (single-flight con lock por sesión): las peticiones
concurrentes esperan su resultado. El refresh se lanza si faltan menos de 30 s para `exp`. El
nuevo par se guarda antes de liberar el lock; si el OP detecta reutilización y revoca la
familia, la sesión se destruye. En CLU-01 el lock pasa al almacén compartido.

### Back-channel logout

Valida el logout token según ADR 0010: `typ` `logout+jwt`, firma con la JWKS del issuer,
`iss`, `aud`=`portal-admin-bff`, `iat`/`exp`, `events` con el evento de logout, `sid`, sin `nonce`,
y `jti` en caché de repetición hasta `exp`. La entrega es al menos una vez: destruir una sesión
ya inexistente responde 200. El índice `sid` → sesiones se mantiene en el almacén.

### Step-up (MFA-03, ADR 0017)

`PrivilegedStepUp` valida la concesión detrás del token presentado, y el BFF presenta su propio
token, así que el contrato no cambia. Ante 403 `reauthentication_required` el portal navega a
`/login?prompt=login&max_age=0&returnTo=<pantalla>`. El callback comprueba que `auth_time` es
posterior al inicio de la transacción, sustituye los tokens de la misma sesión, rota el
identificador y revoca el refresh anterior. El portal no decide el nivel: lo sigue decidiendo el OP.

### Cambios en auth-server

- `SecurityConfig`: nueva cadena `@Order` antes de la cadena por defecto con
  `securityMatcher("/bff/portal-admin/**")`, sin `formLogin`, sin sesión HTTP de Spring
  (`STATELESS`; la sesión es la del BFF), CSRF propio y CORS desactivado. Sin ella, la cadena por
  defecto la deniega (`anyRequest().denyAll()`). `adminApi` no cambia: sigue sin estado y con
  bearer de audiencia `GLOBAL_ADMIN`.
- Configuración `bff.portal-admin.*` (issuer, client id, secreto, origen, URIs, tiempos) validada
  al arrancar como `OidcProperties`; módulo desactivado si falta el secreto.
- `oidc.allowed-origins` y CSP no cambian (mismo origen, `connect-src 'self'`).
- `db/schema.sql`: sin cambios; `oidc_client` ya tiene secreto, PKCE, back-channel y audiencias.
  El seed de auth-e2e (`scripts/seed.mjs`) y `PortalE2eServer` añaden `portal-admin-bff`.

## Consecuencias

- Los tokens administrativos dejan el navegador; un XSS puede usar la sesión mientras la
  pestaña está abierta, pero no exfiltrar tokens ni el refresh.
- auth-server aloja un RP además del OP; la separación por HTTP, cadena y cookie es obligatoria
  y se revisa en cada cambio del módulo.
- `oidc-session.ts`, `session-storage.ts` y el interceptor de bearer se retiran en BFF-03.

## Implementación y estado

BFF-02/03/04 completaron la configuración confidencial, el RP de servidor, las sesiones/cookies,
el proxy acotado, CSRF, logout, back-channel, step-up y la retirada del cliente y del manejo de
tokens desde el navegador. Las regresiones viven en auth-server, portal-admin y auth-e2e; sus
informes fechados están en `docs/history/PLAN_ACCION_AVANCE_BFF01_2026-10-19.md` hasta
`BFF04_2026-10-19.md`. OPS-05 verificó el flujo integrado en staging; véase
`docs/history/PLAN_ACCION_AVANCE_OPS05_2026-10-22.md`.

CLU-01 implementa almacenes JDBC compartidos para sesiones OP/BFF y transacciones de login. Los
payloads con credenciales se cifran en reposo y el índice de cierre por `sid`/`sub` usa HMAC. El
perfil local puede seguir en memoria; el perfil desplegable usa PostgreSQL y falla cerrado ante su
indisponibilidad. CLU-02/03 siguen pendientes, así que el despliegue operativo continúa en una
instancia hasta validar los pasos de autorización concurrentes y la pérdida de nodo.
