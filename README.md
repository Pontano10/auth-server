# auth-e2e

Pruebas end-to-end del conjunto de identidad de construk.es y tabla de compatibilidad de sus versiones.

| Componente | Repositorio | Artefacto |
| --- | --- | --- |
| auth-server | `construk/auth-server` | `ghcr.io/construk/auth-server` |
| portal-admin | `construk/portal-admin` | `ghcr.io/construk/portal-admin` |
| auth-rs-lib | `construk/auth-rs-lib` | `es.construk.security:auth-rs-lib` (Maven Central, o `sha-<commit>` en `versions.yml` para compilarla desde ese commit) |

Cada componente tiene su propio semver. [`versions.yml`](versions.yml) es la combinación validada; cada etiqueta `AAAA.MM.N` de este repositorio congela un conjunto desplegable.

## Stack

[`compose.yml`](compose.yml) levanta la base de datos, auth-server, portal-admin, un resource server de ejemplo compilado con auth-rs-lib ([`resource-server/`](resource-server)) y un gateway nginx que expone un único origen, `http://localhost:8080`, como en producción:

| Ruta | Servicio |
| --- | --- |
| `/auth-server/portal-admin/` | portal-admin |
| `/auth-server/` | auth-server (emisor `http://localhost:8080/auth-server`) |
| `/api/` | API de ejemplo: introspección online y políticas de la audiencia `DEMO_API` |

El resource server solo usa auth-rs-lib para validar tokens (`auth.server.bearer.mode: INTROSPECTION`, roles de la aplicación `DEMO`) y aplicar las políticas. Comparte la red del gateway: auth-rs-lib y el portal solo admiten HTTP en loopback. El esquema se extrae de la imagen de auth-server probada (`/app/db/schema.sql`) y decide el motor: [`compose.postgresql.yml`](compose.postgresql.yml) (PostgreSQL 18.6) si es de PostgreSQL y [`compose.mariadb.yml`](compose.mariadb.yml) (MariaDB 11.8) para las imágenes anteriores. [`scripts/seed.mjs`](scripts/seed.mjs) genera en cada ejecución secretos nuevos, una clave RS256 cifrada como `SecretEnvelope`, los usuarios `superadmin-e2e`, `admin-e2e` y `reader-e2e`, y los clientes `portal-admin-bff` (confidencial, del BFF del portal), `demo-spa` y `demo-api`. Las credenciales son solo de prueba y nunca salen del stack efímero.

Límites de memoria: base de datos 384 MB, auth-server 640 MB, API 320 MB y 32 MB por nginx. En uso se han medido unos 0,9 GB en total.

## Ejecución local

Requiere Docker, JDK 21 y Node 24 (`.node-version`), y una sesión en GHCR (`docker login ghcr.io`) con acceso de lectura a los paquetes.

```bash
npm ci
npx playwright install chromium
scripts/stack.sh up
npx playwright test
scripts/stack.sh down
```

`AUTH_SERVER_TAG`, `PORTAL_ADMIN_TAG` y `AUTH_RS_LIB_VERSION` sustituyen los valores de `versions.yml`. Con `E2E_SKIP_PULL=1` se usan imágenes locales ya etiquetadas como `ghcr.io/construk/...:<tag>`.

Las pruebas ([`tests/`](tests)) cubren discovery y JWKS, login OIDC del portal con PKCE S256 sin tokens persistidos ni errores CSP, logout, vistas del superadministrador y del administrador de aplicación, y la API protegida: 401 sin token, 200 con el rol de la policy, 403 sin él y 401 tras revocar.

## Workflows

| Workflow | Cuándo | Qué hace |
| --- | --- | --- |
| `e2e.yml` | `workflow_call` | Ejecuta la suite con la versión candidata; las entradas vacías toman `versions.yml` |
| `verify.yml` | PR y `main` de este repositorio | actionlint, gitleaks y la suite con `versions.yml` |
| `nightly.yml` | Cada noche | Las imágenes `:main` de todos los servicios entre sí |
| `bump.yml` | `repository_dispatch` `component-released` o a mano | Prueba la release publicada (o la imagen `sha-<commit>` de main de auth-server y portal-admin, en un PR único `bump/<componente>-main`) y abre o refresca el PR de `versions.yml` con el estado `e2e` |
| `tag.yml` | A mano, en `main` | Revalida `versions.yml` y crea el conjunto `AAAA.MM.N` |
| `suite.yml` | `main` | Publica la suite como `ghcr.io/construk/auth-e2e:main` |

Uso desde un servicio, en sus PRs:

```yaml
e2e:
  needs: image
  concurrency:
    group: auth-e2e
    cancel-in-progress: false
  permissions:
    contents: read
    packages: read
  uses: construk/auth-e2e/.github/workflows/e2e.yml@main
  with:
    auth-server: pr-${{ github.event.pull_request.number }}
```

El token de un repositorio llamante no puede clonar este repositorio privado, así que fuera de auth-e2e la suite se extrae de la imagen `ghcr.io/construk/auth-e2e`. Por eso cada paquete GHCR (`auth-server`, `portal-admin`, `auth-e2e`) debe dar acceso de lectura, en *Package settings → Manage Actions access*, a `auth-server`, `portal-admin` y `auth-e2e`. El acceso a los workflows está limitado a los repositorios de `construk` (*Settings → Actions → Access*).

`concurrency` es por repositorio: cada repositorio ejecuta una e2e a la vez; GitHub conserva solo la última ejecución pendiente de cada grupo.

## Runners

Todos los jobs usan `[self-hosted, linux, x64, docker]`, del pool de `construk/github-runners`. El Docker del runner debe tener al menos 1,5 GB para el stack. Los puertos publicados están en ese daemon (`docker`), y [`scripts/forward.mjs`](scripts/forward.mjs) los acerca a `localhost:8080` para el navegador.
