# Estado vivo del plan de acción de identidad

Punto de reanudación único del [plan](PLAN_ACCION_IDENTIDAD_2026-10-15.md). El backlog detallado está en [JSON](plan/identity-action-backlog-2026-10-15.json); cada cierre tiene su informe fechado en docs/history/.

> **26-10-2026:** el punto de reanudación vigente es la [hoja de ruta](HOJA_DE_RUTA.md). Este documento conserva la evidencia técnica por tarea. Desde el 25-10 es un monorepo: `auth-e2e`, `portal-admin` y `auth-rs-lib` están obsoletos, ya no se publica en GHCR y los checks obligatorios de `main` son los de `verify.yml` (el workflow E2E se eliminó).

## Situación (23 de octubre de 2026)

- **51 tareas completadas, 2 en curso y 3 pendientes** (56 en total).
- **BAS-05** se cierra: las verificaciones requeridas de main están configuradas y la política protege también a administradores. Evidencia en la configuración de GitHub comprobada el 22-10-2026.
- **OPS-05** se cierra tras probar en staging SMTP de aplicación, carga válida bajo los límites finales y copia externa/restauración. Véase el [informe de cierre](history/PLAN_ACCION_AVANCE_OPS05_2026-10-22.md).
- **SEC-02** se cierra con el parche acotado de Vite 8.3.4 en portal-admin. El [PR #15](https://github.com/construk/portal-admin/pull/15) y sus checks de imagen/E2E están fusionados; npm audit completo y runtime quedaron en cero.
- **OPS-06** se cierra como dossier y triage inicial: [informe](history/PLAN_ACCION_AVANCE_OPS06_2026-10-22.md) y [estado de aceptación](security/ACCEPTANCE_DOSSIER_2026-10-22.md). La aceptación de release, ASVS L3 y certificación OIDC siguen abiertas; 176 observaciones SAST mantienen revisión contextual diferida.
- **CLU-01** completa el estado compartido para sesiones OP, sesiones/transacciones BFF y límites distribuidos, con cifrado, límites de capacidad y fallo cerrado: [informe](history/PLAN_ACCION_AVANCE_CLU01_2026-10-22.md) y [ADR 0019](adr/0019-estado-compartido-sesiones-y-limites.md). La suite local pasó; PostgreSQL se valida en el check obligatorio del PR porque Docker no está disponible en el host.
- **CLU-02** completa la serialización distribuida de las peticiones con sesión, la atomicidad del step-up con la operación privilegiada y su auditoría, y el uso del reloj de PostgreSQL para los leases del outbox: [informe](history/PLAN_ACCION_AVANCE_CLU02_2026-10-22.md), [ADR 0020](adr/0020-coordinacion-atomica-de-autorizacion.md) y [PR #45](https://github.com/construk/auth-server/pull/45). Pasaron verify, browser, security, postgresql, image y e2e; la comprobación local JDK 25 mantuvo ≥90 % de líneas y ramas.
- **CLU-03** se cierra tras fusionarse el [PR #46](https://github.com/construk/auth-server/pull/46) en el commit `f236695`. El workflow [39812301463](https://github.com/construk/auth-server/actions/runs/39812301463) pasó verify, browser, security, postgresql, image y e2e; midió revocación cruzada en 59 ms, failover en 3.547 s y recuperación tras reinicio de PostgreSQL en 4.055 s, dentro de los objetivos aprobados. La evidencia corresponde al ensayo aislado de CI; staging sigue con una instancia porque no se hizo un despliegue.
- **EXT-01** se fusiona en el [PR #48](https://github.com/construk/auth-server/pull/48), commit `0f565a5`. Pasaron verify, browser, security, postgresql, image y e2e; `notify-e2e` se omitió por condición del PR. Se añade `client_credentials` para identidades de servicio, con scopes y audiencias asignados, política heredada OPAQUE/JWT, introspección, revocación y retención. EXT-05 completa el perfil acotado de recurso único RFC 8707; múltiples recursos y alias URI-audiencia quedan fuera de alcance.
- **EXT-02** se cierra tras fusionarse [auth-server #49](https://github.com/construk/auth-server/pull/49) (`9b63f9f`) y [portal-admin #17](https://github.com/construk/portal-admin/pull/17) (`cdbd15a`). Los seis checks requeridos del servidor —verify, browser, security, postgresql, image y e2e— y los cinco del portal pasaron. El E2E inicial descubrió un fixture que no declaraba el método de autenticación; [auth-e2e #29](https://github.com/construk/auth-e2e/pull/29), fusionada como `b819a3e`, corrigió la semilla y el E2E final de #49 pasó. Evidencia detallada en el [informe EXT-02](history/EXT02_PRIVATE_KEY_JWT_2026-10-23.md). No se ha desplegado ni publicado una release.
- **EXT-03** se cierra al fusionarse [auth-server #50](https://github.com/construk/auth-server/pull/50) en `bbcb8936194f7ea7de46a9429efee7b5ecdb75ab`. Pasaron los seis checks requeridos: verify (873 tests, 0 fallos/errores, 5 omitidos), browser, security, postgresql, image y e2e; `notify-e2e` se omitió por condición. El informe [EXT-03](history/EXT03_PAR_2026-10-23.md) documenta también la verificación local y los límites de certificación. La imagen de la PR generó el tag privado `pr-50`; el push a main subió los tags privados `sha-bbcb8936194f7ea7de46a9429efee7b5ecdb75ab` y `main` ([workflow](https://github.com/construk/auth-server/actions/runs/39935352745)). No hubo despliegue ni release.
- **EXT-04** se completa al fusionarse [auth-server #52](https://github.com/construk/auth-server/pull/52) y [portal-admin #18](https://github.com/construk/portal-admin/pull/18), después de pasar los checks requeridos de ambos repositorios. Añade subjects públicos o pairwise por cliente/sector, mapeos estables y tombstones, validación SSRF del documento de sector y configuración desde el portal. Localmente, JDK 25 ejecutó 903 tests (0 fallos/errores, 5 omitidos), con 95,29 % de líneas y 90,01 % de ramas; portal-admin completó typecheck, lint, 75 tests, build, audit y E2E (17 pasaron, 6 omitidos). Evidencia en el [informe EXT-04](history/EXT04_PAIRWISE_SUBJECTS_2026-10-23.md). No hubo despliegue ni release.
- **EXT-05** se completa al fusionarse el [PR #53](https://github.com/construk/auth-server/pull/53), con los checks requeridos en verde. RFC 8707 admite una URI de recurso absoluta por token, exacta y previamente asignada al cliente; autorización, canje, refresh y `client_credentials` aplican el mismo binding y no permiten retargeting. La implementación conserva las audiencias abstractas heredadas y no anuncia soporte de múltiples recursos. JDK 25 `clean verify`: 906 tests, 0 fallos/errores, 5 omitidos; JaCoCo 95,32 % de líneas y 90,05 % de ramas. Evidencia en el [informe EXT-05](history/EXT05_RESOURCE_INDICATORS_2026-10-23.md). No hubo despliegue ni release.
- **EXT-06** se completa mediante el [PR #54](https://github.com/construk/auth-server/pull/54), con fusión condicionada a que todos los checks requeridos estén en verde. Cada cliente puede fijar el algoritmo de firma de ID token sin fallback silencioso y limitar las claims solicitadas por el parámetro estándar `claims`; consentimiento, valores, `sub`, scopes y datos ausentes se validan en los puntos de emisión y continuación. JDK 25 `clean verify`: 936 tests, 0 fallos/errores, 5 omitidos; JaCoCo 95,17 % de líneas y 90,03 % de ramas. Véase el [informe EXT-06](history/EXT06_ALGORITHM_CLAIMS_2026-10-23.md). No hubo despliegue ni release.
- En curso:

  - **GOV-01**: protección, borrado automático, permisos de Actions y runners están verificados. La API de GitHub devuelve 404 para private vulnerability reporting en los cuatro repositorios privados; falta confirmar su disponibilidad/estado desde la configuración de la organización.
  - **REL-01**: el proceso de release está preparado ([avance](history/PLAN_ACCION_AVANCE_REL01_2026-10-19.md), [procedimiento](RELEASES.md)); la primera publicación 0.1.0 queda a decisión del propietario.

## Configuración GitHub y ramas

Comprobación en GitHub el 22-10-2026. Las cuatro ramas main están protegidas, exigen sus checks y tienen enforce_admins activo. El borrado automático al fusionar está activo en los cuatro repositorios.

| Repositorio | Checks obligatorios en main | Runner registrado |
| --- | --- | --- |
| auth-server | verify, browser, security, postgresql, image, e2e / e2e | 5 self-hosted, online |
| auth-e2e | verified, e2e / e2e | 1 self-hosted, online |
| auth-rs-lib | verified | 1 self-hosted, online |
| portal-admin | verified | 1 self-hosted, online |

Todos los jobs de los cuatro repositorios declaran runs-on self-hosted; no dependen de runners alojados por GitHub. Actions puede aprobar PRs en los cuatro repositorios; el permiso base del token sigue en lectura y los jobs que abren PRs piden permisos de escritura de forma explícita.

Ramas revisadas: las refs remotas bump/auth-rs-lib-0.2.0 y bump/portal-admin-main de auth-e2e se eliminaron; sus cambios ya estaban incorporados o superados por main y no había PR abierto. La [PR auth-e2e #28](https://github.com/construk/auth-e2e/pull/28) fijó la imagen de auth-server en `9b63f9f`; tras aprobar el run bloqueado por GitHub pasaron `repository`, `e2e / e2e` y `verified`, y se fusionó como `be02cda`. La rama local ci/ghcr-image de auth-server era ancestro de main y se eliminó. Las PR [auth-e2e #25](https://github.com/construk/auth-e2e/pull/25) e [infracons-ia #1](https://github.com/construk/infracons-ia/pull/1) y [#2](https://github.com/construk/infracons-ia/pull/2) están fusionadas.

La antigua rama de OPS-05 no se fusiona completa: partía de una revisión anterior y retiraba TLS, el guard de restauración y otros endurecimientos que sí están en main. La variante de Cloudflare Tunnel, la red 10.231.0.0/24 y --local-images ya están integradas. En auth-e2e se conserva sin cambios una rama local antigua con modificaciones de resource-server/mvnw.cmd; no tiene rama remota ni PR pendiente.

## OPS-05: resultados de staging

Entorno de pruebas del propietario en infraestructura-ia, con auth.construk.es detrás de Cloudflare Tunnel. No es producción y la prueba no acredita alta disponibilidad.

- **Flujo HTTPS/proxy/cookies y SMTP de aplicación**: un login OIDC válido atravesó el endpoint público, completó cookies/CSRF y consentimiento, intercambió código por tokens y revocó el token. El servidor generó una notificación de verificación por la ruta normal de auth-server; el outbox registró un evento IDENTITY_MAIL en DELIVERED. SMTP_HOST es Gmail:587 y SMTP_FROM coincide con SMTP_USERNAME; no se usó SES ni se imprimieron credenciales.
- **Carga válida bajo límites finales**: 80 logins, 80 intercambios y 80 revocaciones, a 8/minuto durante 623,9 s; p50 313 ms, p95 395 ms y p99 609 ms para el POST de login. Sin errores HTTP ni 429. Las muestras de Docker observaron hasta 544,8 MiB/2 GiB para auth-server y 91,4 MiB/1 GiB para PostgreSQL.
- **TLS y contingencia de base de datos**: se mantienen los resultados del avance anterior: 20 conexiones PostgreSQL con TLS, rechazo de TCP sin TLS, readiness baja con la base caída y recupera tras reponerla. TLS usa verify-full, CA de solo lectura y límites efectivos.
- **Copia externa**: Google Drive mediante Restic, cifrada. La última copia verificada se creó como 20261021T234634Z; restic check --read-data leyó el repositorio sin errores. El restore aislado y su verificación tardaron 22 s: checksums correctos, 17 bases SQLite, 39 tablas de auth y 8 de consgest. La copia incluye datos y configuración necesarios para restaurar el servicio.
- **Frecuencia y objetivos**: el trabajo programado corre cada hora, pero solo crea la copia diaria a las 03:15 Europe/Madrid. El propietario fijó RTO ≤30 min y RPO ≤24 h. La restauración y verificación observadas tardaron 22 s, y el servicio restaurado alcanzó healthy en una prueba aislada; no se guardó un cronómetro único desde el inicio de la recuperación hasta healthy. Estos resultados corresponden a staging y no se extrapolan a producción. La garantía RPO depende de que la copia diaria termine y su marcador se supervise.
- **Revocación tras restore**: el guard scripts/restore-invalidate-authentication.sql se aplicó antes de iniciar auth-server en la restauración aislada y dejó inactivos sesiones, grants, tokens y códigos anteriores. Una cuenta sintética temporal de prueba, su rol, tokens, sesiones, grants y códigos se eliminaron al terminar; se conservó el evento DELIVERED del outbox como evidencia. superadmin-pruebas no se modificó.

La contraseña Restic no se guarda en Git: el job la lee desde el archivo protegido mediante RESTIC_PASSWORD_FILE (modo 0600). Ese archivo sigue siendo necesario para copias desatendidas; el propietario confirmó que conserva una copia independiente de la clave.

Límites conocidos: los tiempos corresponden a datos de staging pequeños, no garantizan el RTO de producción ni HA. Un JWT validado localmente puede seguir siendo aceptado hasta su expiración (techo actual 300 s más el margen de reloj del consumidor); el guard no cierra sesiones locales que mantengan los RP. La recuperación debe mantener los servicios sensibles en mantenimiento durante esa ventana o exigir introspección online.

## Pendientes del propietario

- Sincronizar en el repositorio consgest los cambios locales de despliegue/ y retirar despliegue/alta/credenciales.txt después de guardar sus secretos, como acordó el propietario.
- Confirmar desde la organización si private vulnerability reporting está disponible para estos repositorios privados y activarlo si corresponde (GOV-01).
- Publicar 0.1.0 solo cuando el propietario lo solicite (REL-01).

## Cómo continuar

Una tarea por PR, rama nueva desde origin/main, checks requeridos en verde antes de fusionar y sin publicar releases. Para pruebas locales se usa JDK 25; el gate de cobertura del servidor conserva el 90 % de líneas y ramas. La revisión de código se mantiene aparte y aplazada.

Siguiente trabajo: **fase R0 de la [hoja de ruta](HOJA_DE_RUTA.md)**. EXT-07/08/09 quedan aparcadas hasta que exista un consumidor. GOV-01 sigue pendiente de la comprobación de Cons en la organización. REL-01 se mantiene aparcada: no se publicará una release mientras Cons quiera seguir iterando. Staging conserva una sola instancia; no se ha desplegado el clúster de CI.
