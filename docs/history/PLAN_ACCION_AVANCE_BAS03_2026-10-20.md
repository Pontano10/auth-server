# Avance BAS-03: CI y evidencias de los tres proyectos (20-10-2026)

## Qué se ha hecho

- Nuevo job `security` en el workflow Verify de auth-server (PR #32):
  - escanea el código y todo el historial Git con gitleaks (la misma imagen fijada que portal-admin y auth-rs-lib);
  - audita el árbol de dependencias contra OSV (`scripts/audit_dependencies.py`).
- El job `verify` guarda también el SBOM CycloneDX (`target/sbom/`).
- La allowlist de gitleaks acepta como no secretos los resúmenes SHA-256 de `docs/audit/*.json`, que daban
  cuatro falsos positivos.

## Cómo queda el pipeline coordinado

- **auth-server**, workflow Verify:
  - tests y gate de cobertura del 90 % (líneas y ramas);
  - SpotBugs/FindSecBugs;
  - PostgreSQL;
  - navegador y passkeys;
  - secretos, OSV y SBOM.
- **auth-server**, workflow Conformance (OID-04): suite oficial OpenID e interoperabilidad.
- **auth-server**, workflow Image: e2e cruzado en auth-e2e.
- **portal-admin**, Verify: formato, tipos, lint, tests, build, `npm audit`, gitleaks y Playwright.
- **auth-rs-lib**, Verify: actionlint, gitleaks y `verify`.
- **auth-e2e**: matriz de compatibilidad, invocada por los PR de los otros repos.
- Cada job compila su propio checkout: no hay dos builds Maven sobre el mismo target. Los runtimes se
  declaran con `setup-java`/`setup-node` y no se registran secretos.

## Pendiente fuera de esta tarea

Que el propietario marque los checks como obligatorios en `main` (BAS-05/GOV-01).
