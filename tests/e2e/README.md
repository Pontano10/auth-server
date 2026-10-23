# Pruebas E2E del conjunto de identidad

Esta suite procede del repositorio histórico `auth-e2e` y ahora vive en el mismo commit que el
servidor, el portal y la biblioteca. El stack está en `deploy/test/`, y el consumidor independiente
de la biblioteca está en `test-apps/resource-server/`.

| Componente | Repositorio | Artefacto |
| --- | --- | --- |
| auth-server | `apps/auth-server/` | `ghcr.io/construk/auth-server` |
| portal-admin | `apps/portal-admin/` | `ghcr.io/construk/portal-admin` |
| auth-rs-lib | `libs/auth-rs-lib/` | `es.construk.security:auth-rs-lib` (Maven Central) |

La tabla heredada [`deploy/test/versions.yml`](../../deploy/test/versions.yml) conserva la combinación
de imágenes publicada que usaba la suite antes de la unificación. Las entregas de la plataforma
compartirán versión de servidor y portal; el SDK mantendrá su versión independiente.

## Stack

[`deploy/test/compose.yml`](../../deploy/test/compose.yml) levanta la base de datos, auth-server,
portal-admin, el resource server compilado con auth-rs-lib
([`test-apps/resource-server/`](../../test-apps/resource-server)) y un gateway nginx que expone un
único origen, `http://localhost:8080`, como en producción:

| Ruta | Servicio |
| --- | --- |
| `/auth-server/portal-admin/` | portal-admin |
| `/auth-server/` | auth-server (emisor `http://localhost:8080/auth-server`) |
| `/api/` | API de ejemplo: introspección online y políticas de la audiencia `DEMO_API` |

El resource server solo usa auth-rs-lib para validar tokens (`auth.server.bearer.mode: INTROSPECTION`, roles de la aplicación `DEMO`) y aplicar las políticas. Comparte la red del gateway: auth-rs-lib y el portal solo admiten HTTP en loopback. El esquema se extrae de la imagen de auth-server probada (`/app/db/schema.sql`) y decide el motor: [`compose.postgresql.yml`](../../deploy/test/compose.postgresql.yml) (PostgreSQL 18.6) si es de PostgreSQL y [`compose.mariadb.yml`](../../deploy/test/compose.mariadb.yml) (MariaDB 11.8) para las imágenes anteriores. [`scripts/seed.mjs`](scripts/seed.mjs) genera en cada ejecución secretos nuevos, una clave RS256 cifrada como `SecretEnvelope`, los usuarios `superadmin-e2e`, `admin-e2e` y `reader-e2e`, y los clientes `portal-admin-bff` (confidencial, del BFF del portal), `demo-spa` y `demo-api`. Las credenciales son solo de prueba y nunca salen del stack efímero.

Límites de memoria: base de datos 384 MB, auth-server 640 MB, API 320 MB y 32 MB por nginx. En uso se han medido unos 0,9 GB en total.

## Ejecución local

Requiere Docker, JDK 21, Node 24 y una sesión en GHCR (`docker login ghcr.io`) con acceso de lectura a los paquetes versionados.

```bash
cd tests/e2e
npm ci
npx playwright install chromium
scripts/stack.sh up
npx playwright test
scripts/stack.sh down
```

`AUTH_SERVER_TAG`, `PORTAL_ADMIN_TAG` y `AUTH_RS_LIB_VERSION` sustituyen los valores de
`deploy/test/versions.yml`. Con `E2E_SKIP_PULL=1` se usan imágenes locales ya etiquetadas como
`ghcr.io/construk/...:<tag>`.

Las pruebas ([`tests/`](tests)) cubren discovery y JWKS, login OIDC del portal con PKCE S256 sin tokens persistidos ni errores CSP, logout, vistas del superadministrador y del administrador de aplicación, y la API protegida: 401 sin token, 200 con el rol de la policy, 403 sin él y 401 tras revocar.

## Workflows

Los workflows activos se coordinan desde `.github/workflows/` en la raíz. Los archivos de workflow
que se importaron bajo `tests/e2e/.github/` pertenecen al historial del repositorio original y no
son entradas activas de GitHub Actions en este monorepo.

## Runners

Los jobs que ejecutan el stack necesitan Docker con al menos 1,5 GB disponibles. Si el Docker corre
en un host remoto, [`scripts/forward.mjs`](scripts/forward.mjs) reenvía el puerto publicado a
`localhost:8080` para el navegador.
