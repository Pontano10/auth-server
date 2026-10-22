# Cierre de OPS-05: aceptación de staging (22-10-2026)

## Alcance

Pruebas en el entorno de staging del propietario, en el VPS infraestructura-ia, detrás de Cloudflare Tunnel (auth.construk.es). No es producción. Los resultados no acreditan alta disponibilidad ni capacidad de producción.

El propietario aprobó para staging **RTO ≤30 minutos** y **RPO ≤24 horas**.

## Resultados

- **Flujo público HTTPS/OIDC**: la ruta pública atravesó Cloudflare Tunnel; login con cookies y CSRF, consentimiento, intercambio de authorization code y revocación completados correctamente.
- **Correo de la aplicación**: SMTP_HOST=smtp.gmail.com, puerto 587/STARTTLS verificado. Se comprobó que SMTP_FROM y SMTP_USERNAME usan la misma cuenta Gmail autorizada. Una petición de verificación desde auth-server produjo un evento IDENTITY_MAIL con estado DELIVERED. No se consultó el buzón para esta notificación concreta; el estado demuestra que el outbox completó la entrega al proveedor SMTP. No se usó SES ni se registraron credenciales.
- **Carga con límites finales**: 80 logins válidos, 80 intercambios de código por token y 80 revocaciones; perfil de 8 logins/minuto durante 623,9 s. Latencia del POST de login: p50 313,1 ms, p95 394,5 ms y p99 609,3 ms. No hubo errores HTTP ni 429. Las muestras de docker stats observaron hasta 544,8 MiB de 2 GiB para auth-server y 91,4 MiB de 1 GiB para PostgreSQL.
- **Base de datos**: TLS verify-full, CA montada como solo lectura, HBA rechaza TCP en claro; 20 conexiones de cliente con TLS. La caída controlada de PostgreSQL hizo caer readiness y el restablecimiento devolvió el servicio a healthy.
- **Copia externa**: el job copia a Google Drive con Restic cifrado. El marcador registró la copia 20261021T234634Z el 2026-10-21T23:47:16Z. restic check --read-data verificó todos los datos del repositorio. La restauración aislada desde latest y su verificación tardaron 22 s; checksums correctos, 17 bases SQLite, base auth con 39 tablas y consgest con 8.
- **Restauración segura**: se restauraron datos, configuración y material TLS en un destino aislado y se ejecutó scripts/restore-invalidate-authentication.sql antes de iniciar auth-server. El servicio llegó a readiness con conexiones TLS; las sesiones, grants, familias/tokens y códigos anteriores quedaron invalidados. La prueba previa de OPS-05 había reproducido la resurrección de una sesión al restaurar una copia anterior y validado este guard.
- **Frecuencia**: cron invoca el script cada hora; el propio script solo ejecuta el backup diario a las 03:15 Europe/Madrid. El log conserva ejecuciones programadas diarias hasta el 21-10 a las 01:15:01 UTC, con marcador externo de éxito a las 01:16:05 UTC. El snapshot 20261021T234634Z (marcador 23:47:16 UTC) fue una copia adicional posterior. El RPO aprobado es ≤24 h y depende de supervisar el éxito diario, no solo la existencia del cron.

El archivo de contraseña Restic en el VPS se conserva con modo 0600 porque la automatización lo necesita a través de RESTIC_PASSWORD_FILE. El propietario confirmó que guarda una copia independiente de la clave.

## Limpieza y seguridad de las pruebas

Se usó una identidad sintética temporal con rol de administración solo para poder ejercitar el endpoint de verificación de correo. Tras la carga se eliminaron esa cuenta y sus roles, tokens, sesiones, grants y códigos; las consultas confirmaron cero filas para la identidad. Se retiraron del equipo y del VPS los ficheros temporales de contraseña, hash y scripts, y se borró la extracción aislada de la copia. Se dejó una fila IDENTITY_MAIL/DELIVERED como evidencia de outbox. La cuenta superadmin-pruebas no se alteró.

## Límites aceptados y pendientes fuera de OPS-05

- La restauración se midió con el conjunto pequeño de staging; no demuestra el RTO de una base de producción.
- No se registró un cronómetro único desde el inicio de la recuperación hasta que el servicio restaurado quedó healthy; sí se midieron la restauración/verificación (22 s) y se observó por separado la disponibilidad healthy con TLS. El RTO aprobado queda como objetivo de staging; no se extrapola a producción.
- Los consumidores que aceptan JWT sin introspección pueden aceptar un access token ya emitido hasta su exp (máximo configurado de 300 s más el margen de reloj). El guard invalida el estado del OP, pero no cierra por sí solo sesiones locales que mantengan los RP. Durante una recuperación, mantener en mantenimiento las APIs sensibles durante esa ventana o exigir introspección online.
- Esta aceptación no cubre HA, dos nodos ni una caída independiente del túnel Cloudflare. Sí se comprobó la ruta HTTPS real y la caída/recuperación de DB.
- Continúan como tareas del propietario subir los cambios locales de despliegue/ a consgest y retirar despliegue/alta/credenciales.txt después de guardar sus secretos.
- La revisión de código queda aplazada; no forma parte del cierre OPS-05.

## Validación local y cierre documental

El código operativo de TLS, túnel, red no conflictiva, --local-images y el guard de restauración ya estaba en main; la rama antigua de OPS-05 no se fusionó porque no contiene esas revisiones actuales y eliminaría endurecimientos. Validación local con JDK 25: `mvnw -B -Djava.version=25 clean verify` terminó con BUILD SUCCESS; 771 tests, 0 fallos, 0 errores y 1 omitido; cobertura JaCoCo 96,47 % de líneas y 90,06 % de ramas. `git diff --check` y la lectura del backlog JSON también pasan. El estado del backlog queda en 40 tareas completas, 2 en curso y 13 planificadas; OPS-06 sigue pendiente.
