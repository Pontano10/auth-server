# Avance CLU-02: coordinación atómica de autorización

Fecha: 22 de octubre de 2026. Estado: completada y fusionada mediante el [PR #45](https://github.com/construk/auth-server/pull/45), revisión `10dc0a419833f1dfa57a8444e099d0f5f751c553`.

## Resultado

Se serializan las peticiones OP con una misma cookie mediante advisory locks de PostgreSQL
adquiridos antes de Spring Session y mantenidos hasta el guardado de la sesión. Las rutas cubren
continuación de autorización, login, consentimiento, MFA, passkeys, cambio/recuperación de
password y logout. Los fallos de base o timeout son fail-closed; las sesiones en memoria continúan
siendo solo para desarrollo de una instancia.

La comprobación de step-up, la operación administrativa y su auditoría se ejecutan en una única
transacción protegida por el lock del usuario. Así, una revocación de sesión, familia o credencial
no puede intercalarse entre comprobar la evidencia reciente y completar el cambio privilegiado.
El flujo de autorización existente mantiene consumo de códigos con bloqueo de fila; las continuaciones
del navegador se protegen con el lock distribuido de sesión, mientras consentimiento y credenciales
persistentes mantienen sus transacciones y locks por usuario.

Los leases de outbox y sus reintentos usan el reloj de PostgreSQL. La reclamación condicional, el
token de lease y la finalización cercada impiden que un worker antiguo cierre una entrega reclamada
por otro. El outbox conserva semántica al menos una vez; el back-channel usa un `jti` estable que
permite al RP deduplicar una repetición cuyo primer resultado se perdió.

El diseño y el orden de locks quedan registrados en [ADR 0020](../adr/0020-coordinacion-atomica-de-autorizacion.md).

## Verificación

La evidencia estructurada está en [identity-action-clu02-results-2026-10-22.json](../audit/identity-action-clu02-results-2026-10-22.json).

- JDK Temurin `25.0.4.1+1 LTS`.
- `mvnw -B -ntp -Psecurity-audit clean verify spotbugs:spotbugs`: 821 pruebas, 0 fallos, 0 errores y 5 saltadas.
- JaCoCo: 7.438/7.722 líneas (96,3222 %) y 3.997/4.430 ramas (90,2257 %); ambos umbrales del 90 % pasaron.
- SpotBugs terminó correctamente: 358 hallazgos reportados (114 de prioridad 2, 244 de prioridad 3 y ninguno de prioridad 1). `git diff --check` pasó.
- Las pruebas dirigidas de bloqueo fail-closed, cookies, step-up y outbox pasaron. El test de dos gestores PostgreSQL está incluido, pero no se ejecutó localmente porque no se configuró `audit.jdbc.url`.
- Los checks obligatorios `verify`, `browser`, `security`, `postgresql`, `image` y `e2e / e2e` pasaron en el PR #45. Runs: Verify `39723827935`; Image/E2E `39723828589`. `notify-e2e` se omitió según su condición para PRs. La ejecución PostgreSQL incluyó la contención entre dos gestores independientes.

## Límites pendientes

La protección distribuida solo se activa con `app.shared-state.mode=jdbc`, base PostgreSQL compartida y el mismo secreto HMAC en todos los nodos. Cada petición OP que trae sesión conserva una conexión del pool durante todo el ciclo Servlet; el tamaño del pool y la contención deben validarse en CLU-03. Hasta completar las pruebas de dos nodos, pérdida de instancia y proxy, se conserva el despliegue de una instancia.

La entrega SMTP sigue siendo al menos una vez y puede duplicarse si el proveedor aceptó un mensaje pero se perdió la respuesta antes de guardar la finalización. Los relojes de los hosts deben seguir sincronizados para la validación de tokens y evidencias; los vencimientos internos del outbox ya usan PostgreSQL como reloj común.

CLU-02 queda contabilizada como completada: **44 tareas completadas, 2 en curso y 10 pendientes**. La siguiente tarea de implementación es **CLU-03**, con despliegue reproducible de dos nodos, balanceador/proxy, pérdida de nodo y pruebas de recuperación.
