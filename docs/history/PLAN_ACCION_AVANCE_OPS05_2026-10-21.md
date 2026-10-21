# Avance OPS-05: validación del entorno desplegado (21-10-2026)

Entorno: la pila de consbonela-gestion en el VPS del propietario, con `auth.construk.es` detrás de un túnel
de Cloudflare (TLS en Cloudflare). Es un entorno de pruebas, no producción.

## Hecho

- **Despliegue**: auth-server actualizado de `a7df522` a `main` (`74b3089`) con copia previa de las bases;
  readiness UP, login en gestion y en el portal comprobados por el propietario.
- **Restauración**: el volcado de `auth` se restaura en una base temporal en 0,6 s sin errores y las filas de
  `oidc_user`, `oidc_client` y `oidc_key` coinciden (`audit_log` tiene un evento posterior a la copia).
- **Reinicio**: tras `docker restart`, la readiness vuelve en unos 16 s.
- **Carga ligera** (k6 desde el VPS, 50 peticiones/s durante 60 s sobre discovery y JWKS): 3.001 peticiones, 0 %
  de fallos, p50 16 ms, p95 40 ms, p99 63 ms; con ~9 % de CPU y 689 MiB. No incluye login ni tokens.
- **Métricas**: `auth_retention_last_success` actualizado, la retención no tenía nada caducado; contadores de
  login y tokens correctos.
- **Aviso de logout a gestion**: tres eventos `OIDC_BACKCHANNEL_LOGOUT` históricos estaban en `DEAD`
  (`DESTINATION_BLOCKED`) porque el despliegue no autorizaba el destino. Se autorizó `https://gestion.construk.es`
  con las IPs de Cloudflare (`oidc.backchannel.destinations` en un fichero montado) y los tres avisos
  siguientes se entregaron al primer intento. Si Cloudflare cambia las IPs, la alerta de eventos `dead` avisa.
- **Receta de staging**: variante para túnel de Cloudflare (`compose.tunnel.yml`, `Caddyfile.tunnel`), red
  `10.231.0.0/24` (los runners usan `172.17-31.x`), 404 para `Host` ajenos y `check_staging_env.py --local-images`.

## Pendiente (OPS-05 sigue en curso)

- Perfil de carga de login/Argon2 y de tokens, acordado con el propietario (sin saltar los límites SEC-01).
- Restaurar datos sin resucitar sesiones revocadas, y registrar el objetivo de recuperación resultante.
- SMTP real con la cuenta Gmail autorizada por el propietario (no SES; aún no configurado ni verificado), TLS
  hacia la base de datos y límites de recursos.
- Fallos de red (base de datos o proxy caídos) y restauración de claves y configuración.

## Comprobación operativa de solo lectura del VPS (21-10-2026)

Sin cambiar la pila ni consultar valores de configuración sensible, se comprobó por SSH:

- PostgreSQL devuelve `SHOW ssl = off`; `pg_stat_ssl` muestra 10 conexiones de cliente a la base `auth` con `ssl=false`.
- docker inspect devuelve Memory=0, MemorySwap=0, NanoCPUs=0 y CpuQuota=0 para auth-server, la aplicación y PostgreSQL; no tienen límites explícitos de memoria ni CPU.

OPS-05 sigue abierto: la aceptación de TLS a base de datos y límites de recursos no se cumple en el estado observado. No se modificó la configuración del despliegue; la carga de login y los fallos controlados siguen pendientes.
