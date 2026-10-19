# Portal de administración de construk.es

SPA independiente para gestionar aplicaciones, clientes OAuth, roles, audiencias,
políticas, usuarios, accesos autorizados y MFA de `auth-server`.

Se conserva Angular **22.2.1**, con CLI/build **22.2.2** y su compilador oficial.
El portal funciona sin Nx, Rspack, Analog ni las otras aplicaciones o bibliotecas
del monorepo. La autenticación privada se ha sustituido con la autorización del
propietario. Las bibliotecas originales permanecen intactas.

## Desarrollo

Usar **Node 24.21.0** y **npm 11.19.0**, definidos en `.node-version` y
`package.json`. El Node 18 instalado originalmente no es compatible. Las
versiones directas son exactas y el lockfile fija las transitivas.
No se necesitan herramientas globales de Angular.

En Windows, si no tienes ese runtime, puedes activar uno portátil en la sesión
actual. Se descarga de Node.js, comprueba su SHA-256 y queda en `.tmp`, sin cambiar
la instalación global:

```powershell
. .\scripts\use-node.ps1
```

```powershell
npm ci --ignore-scripts
npm start
```

Abrir `http://localhost:4200/auth-server/portal-admin/`. El servidor debe estar en
`http://localhost:8080/auth-server`, con su perfil local y base de desarrollo.
El proxy de Angular reenvía únicamente los endpoints necesarios. Los formularios
de acceso y consentimiento pertenecen al servidor.

Registrar el cliente mediante una operación de administración de confianza:

| Propiedad              | Valor                                                          |
| ---------------------- | -------------------------------------------------------------- |
| Aplicación             | `GLOBAL`                                                       |
| ID del cliente         | `portal-admin-spa`                                             |
| Tipo                   | Público, sin secreto                                           |
| PKCE                   | Obligatorio, S256                                              |
| Grants                 | `authorization_code`, `refresh_token`                          |
| Scopes                 | `openid`, `profile`, `email`, `offline_access`                 |
| Audiencia única        | `GLOBAL_ADMIN`                                                 |
| Redirect de desarrollo | `http://localhost:4200/auth-server/portal-admin/auth/callback` |
| Logout de desarrollo   | `http://localhost:4200/auth-server/portal-admin/login`         |

Usar `localhost` en desarrollo, conservando las URIs registradas. El usuario
necesita el rol GLOBAL correspondiente; un administrador de aplicación necesita
además su asignación a la aplicación gestionada. No hay credenciales reales ni
bootstrap administrativo en el bundle.

## Verificación

```bash
npx --no-install playwright install chromium
scripts/verify.sh --install --browser
scripts/verify.sh --auth-server ../auth-server
npm run e2e:dev
```

En Windows, `scripts/verify.ps1` hace lo mismo (`-Install -Browser`, `-AuthServer
-AuthServerProject ..\auth-server`). CI ejecuta `scripts/verify.sh --browser`.

La primera verificación comprueba formato, tipos y plantillas, lint, pruebas,
construcción, dependencias y navegador. La segunda añade el contrato de **65
endpoints** y el servidor real. Necesita JDK 21, Maven Wrapper y la clase
`PortalE2eServer` del proyecto `auth-server`. Arranca una **H2 efímera**, usa
cuentas/claves de prueba y sustituye el correo. No utiliza la base ni SMTP de
producción. Los puertos 8187 y 8097 deben estar libres.

`e2e:dev` repite los flujos con Angular CLI y su proxy real, en los puertos
4200 y 8080, usando también la base y cuentas efímeras del servidor de pruebas.

`npm run verify` ejecuta las comprobaciones habituales. Las escrituras reales se
ejercitan con `-AuthServer`. El CI de `.github/workflows` está preparado para el
futuro repositorio, con permisos de lectura y acciones fijadas por commit.
No hay despliegue automático. No se ha inicializado, limpiado ni publicado Git.

## Autenticación

`oauth4webapi` procesa OIDC. Se comprueban PKCE, state, nonce, emisor, audiencia,
caducidad, firma con JWKS, hash del access token e identidad del perfil. Los tokens
se mantienen **en memoria de cada pestaña**. `sessionStorage` solo contiene la
transacción PKCE temporal; nunca access, refresh o ID tokens.

Recargar requiere reentrada; la sesión SSO del servidor puede evitar introducir
de nuevo la contraseña. La renovación comparte una petición por pestaña y no
se reintenta cuando falla o se pierde su respuesta. Las pestañas tienen refresh
tokens independientes. Logout revoca tokens, limpia las demás pestañas mediante
un aviso sin credenciales y abre la confirmación CSRF del servidor.

El bearer solo se adjunta a `/auth-server/admin/` del mismo origen. Los permisos
se consultan en el servidor, que mantiene la autorización definitiva. Las
mutaciones globales de identidad, contraseña, bloqueo y MFA requieren superadmin;
la asignación de roles de aplicación se gestiona separadamente.

## Producción

```powershell
npm ci --ignore-scripts
npm run verify
```

El bundle es **`dist/portal-admin/browser/`**. Montarlo con
`PORTAL_ADMIN_STATIC_LOCATION`, por ejemplo `file:/app/static/portal-admin/`.
Es una URI de directorio terminada en `/`. No publicar fuentes, herramientas,
`.tmp` ni material de pruebas.

URL: `https://construk.es/auth-server/portal-admin/`. Registrar el callback
`https://construk.es/auth-server/portal-admin/auth/callback` y logout
`https://construk.es/auth-server/portal-admin/login`, conservando las propiedades
del cliente indicadas arriba. El issuer es `https://construk.es/auth-server`.
La SPA y API comparten origen; HTTP solo se permite en loopback de desarrollo.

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

Resultados y límites: [docs/REVIEW_2026-10-07.md](docs/REVIEW_2026-10-07.md).

## Configuración pública por despliegue

`public/portal-config.js` se copia junto al bundle y se carga antes de Angular.
Puede sustituirse en `dist/portal-admin/browser/portal-config.js` sin recompilar:

```javascript
window.portalAdminConfig = {
  issuer: 'https://identity.example/identity',
  clientId: 'my-admin-spa',
  brandName: 'Mi organización',
};
```

Nunca incluir secretos ni tokens. El `base-href` define por defecto callback,
logout local y API. Para un prefijo `/identity`, compilar con
`ng build --base-href /identity/portal-admin/` y registrar las URIs resultantes.
Los overrides `redirectUri`, `postLogoutRedirectUri`, `apiBase` y
`transportOrigin` deben conservar el origen del portal. Discovery admite rutas
diferentes dentro del origen/prefijo del issuer y conserva parámetros de query.
La revocación y el logout del OP son extensiones opcionales: sin endpoint de
logout se cierra solo la sesión local.

Los formularios de aplicaciones y clientes permiten elegir `INHERIT`, `OPAQUE`
o `JWT`. La prioridad del servidor es cliente → aplicación → global. Afecta a
emisiones posteriores, incluido refresh; el ID token sigue siendo JWT firmado.

El refresh acepta que el proveedor omita un ID token nuevo. Cuando lo devuelve,
la firma y claims se vinculan a la autenticación original, incluido su nonce
aunque una renovación previa lo omitiese. No se guardan tokens en storage ni se
restaura una sesión tras recargar. La evidencia de esta revisión está en
`../auth-server/docs/OIDC_REVIEW_2026-10-08_UPDATED.md`.
