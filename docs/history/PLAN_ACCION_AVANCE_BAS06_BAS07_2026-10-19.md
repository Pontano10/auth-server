# Avance BAS-06 y BAS-07 (19 de octubre de 2026)

## BAS-07: auth-e2e en el plan y matriz viva

- auth-e2e #4 fijó auth-server en una imagen Java 25 actual.
- auth-e2e #6: `bump.yml` acepta `sha-<commit>` de auth-server y portal-admin y mantiene un único
  PR `bump/<componente>-main`; el stack e2e levanta PostgreSQL o MariaDB según el esquema de la
  imagen probada (validado contra la imagen del PR #9 de auth-server).
- portal-admin #12 y auth-server #10: cada imagen de `main` envía `component-released`.
- Comprobado en la forja: la imagen de `main` de portal-admin abrió auth-e2e #7 con estado `e2e`
  verde (fusionado) y la de auth-server abrió auth-e2e #8.
- Limitación: dos PR de bump abiertos a la vez chocan en `versions.yml` (líneas contiguas). Se
  resuelve relanzando `Bump component` a mano para el que queda en conflicto.

## BAS-06: verificación independiente de Windows

- auth-server: `scripts/verify.sh`, `verify_security.sh`, `verify_browser.sh` (con `--passkeys`),
  `verify_oidc_official.sh` y `verify_oidc_interop.sh`, con ayudantes en `scripts/lib.sh`; ya
  existía `verify_mariadb.sh`. Mismos pasos que los `.ps1`, que se conservan para Windows.
- CI: nuevo job `browser` en `verify.yml` que ejecuta `verify_browser.sh` y `--passkeys`, igual
  que en local.
- portal-admin #13: `scripts/verify.sh`, usado por su CI.
- Documentación viva (README, apartado 8 del plan, OIDC_CONFORMANCE, WEBAUTHN) con comandos bash
  y rutas relativas a los repositorios hermanos, no a `C:/Dev`.

## Omisiones

- `verify_oidc_official.sh`, `verify_oidc_interop.sh` y `verify_security.sh --frontend` no se han
  ejecutado aún en un runner: requieren el checkout fijado de la suite oficial y los repositorios
  hermanos. BAS-03 sigue en curso hasta ejecutarlos en la forja.
