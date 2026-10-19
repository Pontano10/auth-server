# Avance BAS-05 y SEC-01: verificación en CI y limitador de autenticación

Fecha: **18 de octubre de 2026**. Estado: **SEC-01 completada; BAS-05 en curso** (falta el check
obligatorio en `main`, que configura el propietario).

## BAS-05: tests y gates en cada pull request

- Nuevo [`.github/workflows/verify.yml`](../../.github/workflows/verify.yml) en los runners Linux
  self-hosted, en cada PR y push a `main`:
  - `verify`: `./mvnw -Psecurity-audit clean verify spotbugs:spotbugs` (tests con H2, JaCoCo 90% de
    líneas y ramas, CycloneDX), `scripts/check_static_analysis.py` sobre el XML de SpotBugs y
    los tests de `scripts/tests`. Sube informes como artefacto.
  - `mariadb`: [`scripts/verify_mariadb.sh`](../../scripts/verify_mariadb.sh), equivalente Linux de
    `verify_mariadb.ps1` (misma imagen fijada por digest, mismas suites, contenedor aleatorio que
    se elimina siempre). Adelanta parte de BAS-06.
- `image.yml` no cambia: construye y publica la imagen y lanza auth-e2e; ya no es el único workflow.
- Pendiente (propietario): marcar `Verify / verify` y `Verify / mariadb` como obligatorios en la
  protección de `main`.

## SEC-01: limitador de autenticación

- La tabla de contadores es LRU. Con 10.000 claves descarta primero las ventanas caducadas y
  después las menos usadas, de modo que una avalancha de claves distintas nunca devuelve 429 a un
  cliente nuevo (antes: 429 global, incluidos `/token` e `/introspect`). Un cliente activo
  conserva su contador porque cada petición lo renueva.
- `server.forward-headers-strategy: native` con `server.tomcat.remoteip.internal-proxies` tomado de
  `AUTH_TRUSTED_PROXIES` (regex de IP de proxies propios). Sin la variable no se confía en ningún
  proxy y `X-Forwarded-For` del cliente se ignora; `getRemoteAddr()` (limitador y auditoría)
  devuelve la IP real tras un proxy de confianza. Documentado en [OPERATIONS](../OPERATIONS.md).
- Límite adicional por cuenta (10/minuto, usuario normalizado) en `/login` y
  `/password/recovery/request`; no se consume si la IP ya está limitada.

## Validación

- Ejecución local con JDK 21 (`-Djava.version=21`; el contenedor de trabajo no tiene JDK 25, CI usa
  Temurin 25): 690 pruebas, incluidas las nuevas de `AuthenticationRateLimitFilterTest` y
  `TrustedProxyTest` (Tomcat real: sin proxies de confianza un XFF falsificado no cambia la clave;
  con `127\.0\.0\.1` de confianza, clientes distintos tienen contadores distintos).
- `FactorRecoveryTest.concurrentApprovalsReplaceTheFactorOnlyOnce` agotó su espera de 40 s una vez
  con la batería completa en una máquina de 4 núcleos y pasó al repetirla aislada (26/26). Si se
  repite en CI se trata como fallo real, no como flake.
- SpotBugs: 296 hallazgos registrados, 0 de prioridad alta sin revisar.
- Tests de scripts: 25 OK.
- La aceptación detrás del proxy de staging se repite en OPS-01.
