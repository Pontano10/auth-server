# Avance OPS-05: validación del entorno desplegado (21-10-2026)

Entorno: pila de *consbonela-gestion* en el VPS de staging del propietario, detrás de Cloudflare Tunnel. No es producción.

## Hecho y evidencia

- **PR precedente**: el PR #38 se fusionó en `main` como `5a9bdd3159f977164fc08b6df0a67c1359eae31e`; su rama se eliminó. Los cambios de este avance se preparan en una rama nueva.
- **Copia previa**: antes de tocar TLS/límites se guardaron los dumps de `auth` y `consgest`, roles globales y Compose en `~/consbonela-gestion/despliegue/copias/ops05-pre-tls-20261021T161338Z/`, con permisos restringidos.
- **PostgreSQL TLS**: `ssl=on`; HBA rechaza TCP sin TLS y usa SCRAM en conexiones TLS. auth-server y la aplicación usan `sslmode=verify-full` y CA montada en solo lectura. Se observaron 20 conexiones TCP de clientes con TLS y cero sin TLS; una sonda TCP en claro fue rechazada. La clave del servidor valida con su certificado y el nombre DNS.
- **Límites efectivos**: auth-server 2 GiB, 2 CPU y 512 procesos; aplicación 2 GiB, 2 CPU y 512; PostgreSQL 1 GiB, 1,5 CPU y 256. Cgroups confirmó esos límites y `memory.events` no registró OOM.
- **Healthcheck**: una caída DB mostró que el healthcheck anterior solo probaba discovery y seguía diciendo `healthy`. El Compose del VPS ahora consulta `/actuator/health/readiness` en el puerto interno 8081, que incluye DB, clave de firma y outbox. El contenedor volvió a `healthy` tras recrearse y comprobar readiness.
- **Caída y recuperación DB**: se detuvo PostgreSQL de forma controlada; desde auth-server falló TCP a la DB, mientras discovery seguía en HTTP 200. Al arrancar PostgreSQL, auth-server recuperó el flujo de autorización y las 20 conexiones TLS. En una segunda ventana, el endpoint de readiness dejó de responder con DB fuera y volvió a HTTP 200 al recuperarla.
- **Carga aprobada**: antes de aplicar los límites finales se ejecutaron diez ventanas con 8 intentos válidos y 8 rechazos dummy por ventana, hasta cuatro simultáneos: 160 peticiones; 80 logins válidos, 80 rechazos de usuario desconocido, 80 intercambios/revocaciones de token y 160 cierres RP. p95 de login válido 735 ms, dummy 678 ms y token 863 ms. El primer muestreador no recogió muestras útiles, así que no se atribuye un pico de CPU/memoria a esa serie.
- **Argon2 bajo los límites finales**: diez ventanas de 8 rechazos dummy cada 65 s, cuatro simultáneos; 80/80 rechazos esperados, cero 429 y cero errores. p50 724 ms, p95 1,37 s, p99 1,95 s y p95 del flujo completo 1,86 s. El muestreador observó un máximo de 1.316 MiB para auth-server (2 GiB de límite), 314 MiB para aplicación y 68 MiB para PostgreSQL. Docker informó un 261 % en una muestra pese a la cuota de dos CPU; no se trata como pico normalizado. Esta repetición midió el camino de rechazo Argon2; no el login correcto ni el intercambio de tokens bajo los límites finales.
- **SMTP real**: con la configuración Gmail de runtime se estableció STARTTLS con identidad verificada y Gmail aceptó un único mensaje de prueba al buzón autorizado. No se comprobó la bandeja ni se ejercitó el outbox de la aplicación; queda pendiente confirmar recepción y probar esa ruta.
- **Outbox BCL**: tras las pruebas constan 84 eventos `OIDC_BACKCHANNEL_LOGOUT` entregados y 3 eventos históricos en `DEAD` de antes de corregir la allowlist. Las sesiones locales que mantienen los RP no se invalidan por el guard SQL de restauración.

## Restauración y revocaciones

- Una copia post-TLS de `auth`, `consgest`, roles, Compose, `.env`, configuración local y certificados/clave se guardó en `~/consbonela-gestion/despliegue/copias/ops05-post-tls-20261021T184500Z/`; directorio `0700`, ficheros `0600`. CA y certificado/clave verificaron pareja y SAN. Es una copia local al VPS, no una copia externa.
- Restaurar el dump de `auth` en una DB aislada tardó 0,52 s; coincidieron las ocho tablas revisadas y el estado de sesiones: 0 activas y 88 revocadas.
- Una prueba aislada confirmó el riesgo: restaurar una copia anterior a una revocación reactivó una sesión. Se añadió `scripts/restore-invalidate-authentication.sql`, que invalida sesiones, grants, familias/tokens, códigos OAuth, desafíos y credenciales de recuperación; incrementa la época de todas las identidades y comprueba que no queda nada activo. Probado sobre una restauración aislada: una sesión sintética activa pasó a cero; grants, familias, tokens y códigos activos quedaron en cero.
- **Arranque tras restauración**: en una red Docker temporal `internal`, se levantó PostgreSQL 18.6 con TLS, se restauró `auth.dump`, se aplicó el guard y arrancó auth-server hasta `healthy`, con el outbox desactivado para que la copia no llamase a RP. Las variables runtime, `auth-server-local.yml`, Compose, CA y certificado/clave coincidían byte a byte con la instantánea post-TLS. El servidor de prueba comprobó readiness y mantuvo 10 conexiones TLS y cero en claro. Se eliminaron el servidor temporal, la DB y la red al acabar.
- El reinicio anterior tardó unos 16 s hasta readiness. La restauración de una base pequeña no fija RTO de producción. No se verificó una frecuencia de backup periódica/remota, así que no hay RPO medido todavía. Los JWT autocontenidos aceptados sin introspección podrían seguir siendo válidos hasta `exp` (máximo predeterminado 300 s, más skew); el guard tampoco emite BCL a los RP.

## Validación local del cambio

- `./mvnw -q -Djava.version=21 clean verify`: correcto; 771 pruebas, 0 fallidas, 0 errores y 1 omitida. JaCoCo: 96,50 % de líneas y 90,06 % de ramas (umbral 90 % en ambos).
- `git diff --check`, análisis sintáctico de `generate-db-tls.sh`, parseo del backlog JSON, `docker compose config --quiet` en el VPS para las variantes base y Cloudflare, y smoke de arranque contra DB restaurada: correctos.
- La consulta de roles del cliente disponible en el staging a `/provision/apps/CONSGEST/roles` devolvió HTTP 403. No se amplió la allowlist ni se modificó ninguna cuenta; falta una identidad con permisos administrativos de aprovisionamiento para repetir login/token/revocación bajo los límites finales.

## Pendiente; OPS-05 sigue abierto

- Acordar RTO/RPO y verificar periodicidad/copia fuera del VPS; la pregunta al propietario está pendiente.
- Confirmar que llegó el correo Gmail autorizado y probar el flujo real de outbox de la aplicación.
- Repetir el flujo válido login → token → revocación bajo los límites finales. `alta/credenciales.txt` solo contiene credenciales del cliente; el cliente de staging no puede aprovisionar usuarios (HTTP 403) y no hay contraseña de `superadmin-pruebas` ahí. No se cambió esa cuenta ni se guardó una contraseña en la conversación.
- Mantener como tareas del propietario subir los cambios de `despliegue/` a `consgest` y retirar `despliegue/alta/credenciales.txt` cuando haya guardado los secretos.
