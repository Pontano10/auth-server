# Avance CLU-01: sesiones compartidas y límites aislados

Fecha: 22 de octubre de 2026. Estado: correcciones locales verificadas; los checks obligatorios del PR deben pasar antes del merge.

## Resultado

El perfil desplegable usa PostgreSQL para compartir sesiones OP/BFF, transacciones de login y límites de autenticación entre instancias. Las sesiones OP se guardan con Spring Session JDBC; los atributos se serializan con tamaño y filtro de clases acotados y se cifran con AES-GCM. Los secretos de las sesiones BFF y transacciones OAuth también se cifran y se ligan al hash de sus identificadores. Los índices `sid`/`sub` y las claves del limitador contienen pseudónimos HMAC con separación de dominio.

El limitador usa contadores atómicos con reloj de PostgreSQL y un máximo configurable de claves. La creación de claves y las altas de sesiones/transacciones BFF se serializan con filas guard para no exceder las capacidades bajo concurrencia. Una base caída produce `503` sin recurrir a estado local; al llenarse el limitador, solo se rechazan claves nuevas con `429`. Los datos de sesión y ventanas antiguas se eliminan al aplicar el guard de restauración.

El perfil local puede usar almacenes en memoria de una instancia. El perfil desplegable usa JDBC por defecto, exige las tablas de `db/schema.sql` y no inicializa ni migra el esquema al arrancar. La confianza en proxies queda vacía salvo allowlist explícita.

## Verificación

La evidencia estructurada está en [identity-action-clu01-results-2026-10-22.json](../audit/identity-action-clu01-results-2026-10-22.json).

- JDK Temurin `25.0.4.1+1`.
- `mvnw -B -ntp -Psecurity-audit clean verify spotbugs:spotbugs`: 791 pruebas, 0 fallos, 0 errores y 3 saltadas; `BUILD SUCCESS`.
- JaCoCo: 7.272/7.542 líneas (96,42 %) y 3.900/4.332 ramas (90,0277 %); el gate mínimo de líneas y ramas pasó.
- El fixture local de navegador explícito en modo memoria pasó 29/29 pruebas Playwright después de excluir Spring Session JDBC, que depende de las tablas PostgreSQL.
- SpotBugs terminó sin fallos; el filtro de análisis estático registró 350 hallazgos y cero hallazgos de prioridad alta sin revisar. `git diff --check` y la validación sintáctica del backlog JSON pasaron.
- Los 29 tests Playwright locales pasaron; la comprobación encontró Node 24.19.0, pero el `npm.cmd` del sistema se ejecutó con Node 18.16.0 (npm 9.5.1). El check `browser` de CI pasó usando Node 24, incluidos passkeys con tokens opacos y JWT. `npm audit` no pudo consultar su endpoint de advisories (HTTP 503 local y timeout en CI); el job de seguridad ahora audita el lockfile completo contra OSV. La comprobación local cubrió las 4 versiones fijadas y no encontró advisories; los cuatro tests del auditor OSV pasan y el job `security` pasó.
- La suite y cobertura pasaron en Verify run `39718097063`; el job `security` pasó con Gitleaks y OSV. El job de imagen y el E2E pasaron en Image run `39718097531` (`notify-e2e` se omite para PR por diseño).
- La regresión nueva reprodujo la persistencia JDBC de `auth.transactions` mediante `JdbcIndexedSessionRepository` y confirmó que autenticación, MFA, recuperación passkey y consentimiento sobreviven a recargas entre peticiones. El E2E CI anterior falló porque los cambios anidados del mapa mutable no marcaban el atributo de sesión como modificado; se reasigna ahora el agregado. El check `e2e / e2e` pasó en MariaDB en `92aa2ad` (Image run `39718097531`); se cerró el fallo de login.
- La ejecución PostgreSQL local no se pudo realizar porque el daemon de Docker no está disponible. El job `postgresql` pasó en el run `39718097063` e incluyó los escenarios JDBC y de esquema PostgreSQL.

## Límites pendientes

CLU-01 comparte las sesiones y los límites, pero no hace todavía atómicos todos los pasos de autorización. Se mantiene una sola instancia hasta completar CLU-02 y CLU-03 y validar la pérdida de nodo. El estado de G1 permanece abierto.
