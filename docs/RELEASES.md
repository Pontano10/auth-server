# Releases de la plataforma y del SDK

La plataforma usa una versión conjunta. `apps/auth-server/pom.xml` es la fuente de verdad y lleva
`X.Y.Z-SNAPSHOT` mientras se desarrolla la siguiente versión; `npm run version:check` comprueba que
el agregador Maven y el paquete privado del portal coinciden. El servidor y el portal comparten la
revisión Git y sus etiquetas de imagen. El SDK mantiene su coordenada y versión independientes en
`libs/auth-rs-lib/pom.xml`.

## Estado de aceptación (22 de octubre de 2026)

El artefacto sigue en `0.1.0-SNAPSHOT`; no se ha publicado una versión de producción. OPS-05
validó operaciones en staging, y OPS-06 documenta sus evidencias y riesgos restantes. Eso no
declara aceptada una release: el objetivo ASVS L3 no está verificado, no se ha ejecutado una
certificación OIDC oficial ni un pentest independiente, y todavía falta resolver la aplicabilidad
y evidencia de los controles ASVS. Véase el [dossier de aceptación](security/ACCEPTANCE_DOSSIER_2026-10-22.md).

## Publicar una versión

1. En un pull request, cambiar `apps/auth-server/pom.xml` a `X.Y.Z` (sin `-SNAPSHOT`) y cerrar en `CHANGELOG.md` la
   sección `## X.Y.Z — AAAA-MM-DD`. `scripts/tests/test_release_scripts.py` comprueba que la sección existe.
2. Al fusionarlo en `main` (el PR ya pasó Verify), el workflow `release-draft.yml` deja un borrador de release `vX.Y.Z`
   sobre ese commit, con la sección del CHANGELOG como notas. Si el tag ya existe no hace nada.
3. Publicar el borrador es la aprobación. GitHub crea el tag `vX.Y.Z` y `image.yml` rechaza el
   release si el tag no coincide con la versión del pom y comprueba que las imágenes se construyen.
   No se publican imágenes en ningún registro. El conjunto se valida con los tests e2e de este
   monorepo (`tests/e2e`) en cada pull request.
4. Volver a `X.Y.(Z+1)-SNAPSHOT` (o la siguiente menor) en `apps/auth-server/pom.xml` y abrir una sección
   `## ... — sin publicar` en `CHANGELOG.md`.

Cada versión queda identificada por su tag `vX.Y.Z`. Para obtener sus imágenes, construirlas desde
ese tag (llevan las etiquetas OCI `version` y `revision`):

```bash
git checkout vX.Y.Z
./mvnw -f apps/auth-server/pom.xml -B -ntp -DskipTests clean package
npm ci --ignore-scripts && npm run --workspace @construk/portal-admin build
docker build --build-arg VERSION=X.Y.Z --build-arg REVISION="$(git rev-parse HEAD)" -t auth-server:X.Y.Z apps/auth-server
docker build --build-arg VERSION=X.Y.Z --build-arg REVISION="$(git rev-parse HEAD)" -t portal-admin:X.Y.Z apps/portal-admin
```

Las imágenes publicadas en GHCR antes de la unificación en monorepo quedan descartadas.
Preparar o publicar una entrega de plataforma no publica el SDK.

## Versiones del SDK

El SDK conserva `es.construk.security:auth-rs-lib` y su propiedad `revision`, y se publica desde
`libs/auth-rs-lib/` con etiquetas `sdk-vX.Y.Z`, sin alterar la versión de plataforma:

1. En un pull request, poner `<revision>X.Y.Z</revision>` en `libs/auth-rs-lib/pom.xml` y la sección
   `## X.Y.Z — AAAA-MM-DD` en `libs/auth-rs-lib/CHANGELOG.md`.
2. Tras fusionarlo en `main` (el PR ya pasó Verify), lanzar a mano **Publish SDK to Maven Central**
   (`sdk-release.yml`) con la versión. Comprueba la versión, que no exista en Central y que Verify pasó
   en ese commit; después firma, publica, crea `sdk-vX.Y.Z` y adjunta los artefactos firmados.
3. El entorno `maven-central` de este repositorio guarda `CENTRAL_USERNAME`, `CENTRAL_PASSWORD`,
   `GPG_PRIVATE_KEY` y `GPG_PASSPHRASE`; sus revisores obligatorios son la aprobación.
4. Volver a `X.Y.(Z+1)-SNAPSHOT` y abrir `## ... — sin publicar` en el CHANGELOG del SDK.

El repositorio independiente `construk/auth-rs-lib` queda en desuso.
