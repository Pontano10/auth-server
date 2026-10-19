# Releases de auth-server

auth-server usa versionado semántico. `pom.xml` lleva `X.Y.Z-SNAPSHOT` mientras se desarrolla la
siguiente versión; las imágenes de `main` siguen publicándose como `sha-<commit>` y `main`.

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
