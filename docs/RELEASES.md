# Releases de auth-server

auth-server usa versionado semántico. `pom.xml` lleva `X.Y.Z-SNAPSHOT` mientras se desarrolla la
siguiente versión; las imágenes de `main` siguen publicándose como `sha-<commit>` y `main`.

## Estado de aceptación (22 de octubre de 2026)

El artefacto sigue en `0.1.0-SNAPSHOT`; no se ha publicado una versión de producción. OPS-05
validó operaciones en staging, y OPS-06 documenta sus evidencias y riesgos restantes. Eso no
declara aceptada una release: el objetivo ASVS L3 no está verificado, no se ha ejecutado una
certificación OIDC oficial ni un pentest independiente, y todavía falta resolver la aplicabilidad
y evidencia de los controles ASVS. Véase el [dossier de aceptación](security/ACCEPTANCE_DOSSIER_2026-10-22.md).

## Publicar una versión

1. En un pull request, cambiar `pom.xml` a `X.Y.Z` (sin `-SNAPSHOT`) y cerrar en `CHANGELOG.md` la
   sección `## X.Y.Z — AAAA-MM-DD`. `scripts/tests/test_release_scripts.py` comprueba que la sección existe.
2. Al fusionarlo y pasar Verify en `main`, `prepare-release.yml` deja un borrador de release `vX.Y.Z`
   sobre ese commit, con la sección del CHANGELOG como notas. Si el tag ya existe no hace nada.
3. Publicar el borrador es la aprobación. GitHub crea el tag y `image.yml`:
   - rechaza el release si el tag no coincide con la versión del pom;
   - publica `ghcr.io/construk/auth-server:X.Y.Z` con las etiquetas OCI `version` y `revision`;
   - avisa a auth-e2e, que valida la imagen y abre el pull request de `versions.yml`.
4. Fusionado ese pull request, `tag.yml` de auth-e2e congela la combinación validada en una etiqueta
   `AAAA.MM.N`.
5. Volver a `X.Y.(Z+1)-SNAPSHOT` (o la siguiente menor) en `pom.xml` y abrir una sección
   `## ... — sin publicar` en `CHANGELOG.md`.

Cada imagen desplegable queda identificada por versión (`X.Y.Z`) y revisión (el commit del tag).
