# Avance REL-01 — 19 de octubre de 2026

**Tarea:** versionar y publicar releases de auth-server. **Estado:** en curso (proceso listo; falta publicar la primera versión).

## Entregado

- `pom.xml` pasa de `0.0.0` a `0.1.0-SNAPSHOT`.
- `CHANGELOG.md` con la sección de 0.1.0 (sin publicar).
- `.github/workflows/prepare-release.yml`: tras Verify en `main`, si la versión del pom es `X.Y.Z`
  y el tag no existe, deja un borrador de release `vX.Y.Z` sobre ese commit con su sección del CHANGELOG.
- `image.yml` rechaza un release cuyo tag no coincide con la versión del pom; ya publicaba
  `:X.Y.Z` con las etiquetas OCI `version`/`revision` y avisaba a auth-e2e.
- `scripts/project_version.sh`, `scripts/changelog_section.sh` y sus tests
  (`scripts/tests/test_release_scripts.py`).
- Procedimiento en [docs/RELEASES.md](../RELEASES.md).

## Aceptación

- Imagen identificada por versión y revisión: sí, en cada release (`:X.Y.Z`, etiquetas OCI).
- Combinación validada en una etiqueta de auth-e2e: el bump de auth-e2e acepta `X.Y.Z` y `tag.yml`
  congela el conjunto; se comprobará con la primera release.

## Pendiente

- Publicar 0.1.0: PR que fija `0.1.0` en el pom y fecha la sección del CHANGELOG, y publicar el
  borrador que deja `prepare-release.yml`. Es decisión del propietario.
