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
2. Al fusionarlo y pasar Verify en `main`, `prepare-release.yml` deja un borrador de release `vX.Y.Z`
   sobre ese commit, con la sección del CHANGELOG como notas. Si el tag ya existe no hace nada.
3. Publicar el borrador es la aprobación. GitHub crea el tag y `image.yml`:
   - rechaza el release si el tag no coincide con la versión del pom;
   - publica `ghcr.io/construk/auth-server:X.Y.Z` y `ghcr.io/construk/portal-admin:X.Y.Z` con las etiquetas OCI `version` y `revision`;
    - envía el aviso heredado a `auth-e2e` para validar las imágenes y actualizar su `versions.yml`.
4. En la transición actual, `auth-e2e` mantiene esa matriz y sus etiquetas de combinación `AAAA.MM.N`.
   MONO-05 sustituirá este paso por la verificación del conjunto desde este repositorio; hasta entonces,
   no se debe tratar la matriz heredada como una entrega del monorepo.
5. Volver a `X.Y.(Z+1)-SNAPSHOT` (o la siguiente menor) en `apps/auth-server/pom.xml` y abrir una sección
   `## ... — sin publicar` en `CHANGELOG.md`.

Cada imagen desplegable queda identificada por versión (`X.Y.Z`) y revisión (el commit del tag).
Preparar o publicar una entrega de plataforma no publica el SDK.

## Versiones del SDK

El SDK conserva `es.construk.security:auth-rs-lib` y su propiedad `revision`. Sus futuras
publicaciones usan etiquetas `sdk-vX.Y.Z`; no alteran la versión de plataforma. Las coordenadas,
artefactos y workflows del SDK deben validarse desde `libs/auth-rs-lib/` antes de preparar esa
entrega.
