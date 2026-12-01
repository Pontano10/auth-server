# Portal de administración de construk.es

SPA independiente para gestionar aplicaciones, clientes OAuth, roles, audiencias,
políticas, usuarios, accesos autorizados y MFA de `auth-server`.

Se conserva Angular, CLI y build **22.2.2**, con el compilador oficial.
El portal funciona sin Nx, Rspack, Analog ni las otras aplicaciones o bibliotecas
del monorepo. La autenticación privada se ha sustituido con la autorización del
propietario. Las bibliotecas originales permanecen intactas.

## Desarrollo

Usar **Node 26.14.0** y **npm 11.21.3**, definidos en `.node-version` y el
`package.json` raíz. Las versiones directas son exactas y el lockfile raíz fija
las transitivas del portal y la suite `tests/e2e`.
No se necesitan herramientas globales de Angular.

En Windows, si no tienes ese runtime, puedes activar uno portátil en la sesión
actual. Se descarga de Node.js, comprueba su SHA-256 y queda en `.tmp`, sin cambiar
la instalación global:

```powershell
. .\apps\portal-admin\scripts\use-node.ps1
```

```powershell
npm ci --ignore-scripts
npm run --workspace @construk/portal-admin start
```

Abrir `http://localhost:4200/auth-server/portal-admin/`. El servidor debe estar en
`http://localhost:8080/auth-server`, con su perfil local y base de desarrollo.
El proxy de Angular reenvía únicamente el BFF (`/auth-server/bff/**`). Los formularios
de acceso y consentimiento pertenecen al servidor.

El portal no tiene cliente OIDC propio: usa el BFF de auth-server (ADR 0018), que
registra el cliente confidencial `portal-admin-bff` con Code+PKCE S256, scopes
`openid profile email offline_access` y audiencia única `GLOBAL_ADMIN`. Su redirect es
`{issuer}/bff/portal-admin/callback` y su logout `{issuer}/portal-admin/login`; el secreto
se configura en el servidor con `BFF_PORTAL_ADMIN_CLIENT_SECRET` y el origen del portal
con `BFF_PORTAL_ADMIN_ORIGIN`. En desarrollo el origen es `http://localhost:4200`.

Usar `localhost` en desarrollo. El usuario
necesita el rol GLOBAL correspondiente; un administrador de aplicación necesita
además su asignación a la aplicación gestionada. No hay credenciales reales ni
bootstrap administrativo en el bundle.

## Verificación

```bash
npm exec --workspace @construk/auth-e2e -- playwright install chromium
npm run --workspace @construk/portal-admin verify
npm run e2e:ui
npm run dev
```

En Windows, `scripts/verify.ps1` admite la instalación desde el lockfile raíz. CI instala el
workspace completo desde la raíz antes de verificar el portal.

La primera verificación comprueba formato, tipos y plantillas, lint, pruebas,
construcción, dependencias y navegador. La segunda añade el contrato estático de
rutas/métodos y el servidor real. Necesita JDK 21, Maven Wrapper y la clase
`PortalE2eServer` del proyecto `auth-server`. Arranca una **H2 efímera**, usa
cuentas/claves de prueba y sustituye el correo. No utiliza la base ni SMTP de
producción. Los puertos 8187 y 8097 deben estar libres.

`npm run e2e:dev` repite los flujos con Angular CLI y su proxy real, en los puertos
4200 y 8080, usando también la base y cuentas efímeras del servidor de pruebas.

`npm run --workspace @construk/portal-admin verify` ejecuta las comprobaciones de este workspace.
Los recorridos con el conjunto real se ejecutan mediante `npm run e2e`; el stack usa artefactos
construidos desde el mismo checkout. Los workflows de la raíz del monorepo (`.github/workflows`) fijan las acciones
por commit. El workflow de imagen construye los artefactos sin publicarlos ni desplegarlos.

## Estado de seguridad

La corrección del aviso de Vite quedó fusionada en `main`: `@angular/build` usa un
override acotado que resuelve Vite **8.3.4**, sin cambiar la versión de Angular ni
forzar una migración. El 22-10-2026, `npm audit` devolvió cero vulnerabilidades en
el árbol completo y en runtime; instalación limpia, lint, tipos, 70 pruebas unitarias,
build de producción y 17 pruebas Playwright pasaron. Se omitieron seis casos que
requieren el servidor real. La evidencia reproducible está en
[npm-remediation-2026-10-22.json](docs/audit/npm-remediation-2026-10-22.json).
La revisión de 7 de octubre enlazada más abajo es histórica y no representa el
estado actual de dependencias.

## Autenticación

El navegador no recibe tokens. El login va a `/auth-server/bff/portal-admin/login`, que
hace Code+PKCE con el OP y valida state, nonce, emisor, firma y claims en el servidor.
La sesión del portal es la cookie `__Host-portal-admin-session` (`HttpOnly`, `Secure`,
`SameSite=Strict`); `GET /session` devuelve la identidad y el token CSRF, nunca tokens.
Recargar conserva la sesión hasta su caducidad (30 minutos de inactividad, 8 horas en
total). No se usa `localStorage` ni `sessionStorage`.

Las llamadas a la API van a `/auth-server/bff/portal-admin/api/`, que reenvía solo a
`/auth-server/admin/` con el access token y renueva el refresh en el servidor. Las
escrituras llevan `X-CSRF-Token` y deben salir del mismo origen. Logout cierra la sesión
del BFF, revoca el refresh, limpia las demás pestañas mediante un aviso sin credenciales
y abre la confirmación del servidor. La reautenticación pide al BFF `prompt=login` y
`max_age=0` y vuelve a la pantalla actual.

Los permisos se consultan en el servidor, que mantiene la autorización definitiva. Las
mutaciones globales de identidad, contraseña, bloqueo y MFA requieren superadmin;
la asignación de roles de aplicación se gestiona separadamente.

## Producción

```powershell
npm ci --ignore-scripts
npm run --workspace @construk/portal-admin verify
```

El bundle es **`dist/portal-admin/browser/`**. Montarlo con
`PORTAL_ADMIN_STATIC_LOCATION`, por ejemplo `file:/app/static/portal-admin/`.
Es una URI de directorio terminada en `/`. No publicar fuentes, herramientas,
`.tmp` ni material de pruebas.

URL: `https://construk.es/auth-server/portal-admin/`. El cliente `portal-admin-bff`
registra el callback `https://construk.es/auth-server/bff/portal-admin/callback` y el
logout `https://construk.es/auth-server/portal-admin/login`. El issuer es
`https://construk.es/auth-server`. El portal, el BFF y la API comparten origen; HTTP solo
se permite en loopback de desarrollo.

`oidc.allowed-origins` debe contener los orígenes exactos de los clientes web de
confianza. Se utiliza para CORS y las redirecciones de formularios en CSP. El
perfil local incluye `http://localhost:4200`; producción usa los dominios HTTPS
autorizados, sin rutas ni comodines.

El servidor actualizado publica Discovery estándar y `Referrer-Policy: strict-origin`,
que permite el formulario y oculta rutas y parámetros. El bundle usa scripts y
estilos externos, no genera sourcemaps y se ha comprobado con la CSP del servidor.
Validar proxy, TLS, cookies seguras, cliente y datos existentes en staging antes
de promover el conjunto a producción.

## Mantenimiento

Consultar la [matriz de Angular](https://angular.dev/reference/versions) antes de
cambiar versiones. Actualizar Angular de forma coherente, regenerar el lockfile
con el npm fijado y repetir ambas verificaciones. No omitir la validación de
peers ni aplicar cambios mayores de forma automática para resolver conflictos.
Dependabot propone actualizaciones mensuales sin fusionarlas; los cambios
mayores se revisan deliberadamente.

Registro histórico: [docs/REVIEW_2026-10-07.md](docs/REVIEW_2026-10-07.md).

## Configuración pública por despliegue

`public/portal-config.js` se copia junto al bundle y se carga antes de Angular.
Puede sustituirse en `dist/portal-admin/browser/portal-config.js` sin recompilar:

```javascript
window.portalAdminConfig = {
  brandName: 'Mi organización',
};
```

Nunca incluir secretos ni tokens. El `base-href` define el BFF y la API: para un prefijo
`/identity`, compilar con `ng build --base-href /identity/portal-admin/`. Los overrides
`bffBase`, `apiBase` y `transportOrigin` deben conservar el origen del portal.

Los formularios de aplicaciones y clientes permiten elegir `INHERIT`, `OPAQUE`
o `JWT`. La prioridad del servidor es cliente → aplicación → global. Afecta a
emisiones posteriores, incluido refresh; el ID token sigue siendo JWT firmado.
