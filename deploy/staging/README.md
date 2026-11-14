# Staging de referencia (OPS-01)

Pila mínima y reproducible para un staging con issuer público:

- `proxy`: Caddy, con HTTPS automático para `STAGING_DOMAIN`, cuerpo máximo de 64 KB y HSTS.
- `auth-server` y `portal-admin`: imágenes construidas en el propio host desde un tag o commit (no se publica nada en ningún registro).
- `db`: PostgreSQL 18.6 en una red interna sin salida; TLS obligatorio entre auth-server y PostgreSQL.

El origen público es único, como en producción: `https://<dominio>/auth-server/`. auth-server solo confía
en `X-Forwarded-*` cuando la petición viene de la IP fija del proxy (`AUTH_TRUSTED_PROXIES`, SEC-01).

Esta plantilla de referencia no se despliega automáticamente y no sustituye el Compose del VPS de OPS-05.
El TLS público del túnel y el TLS de PostgreSQL son capas distintas; la plantilla exige ambos.

## Despliegue

La variante de túnel usa `!override` y requiere Docker Compose v2.24.4 o posterior.

1. Copiar la configuración y rellenarla desde el gestor de secretos del entorno. `staging.env` está en
   `.gitignore` y no forma parte de ninguna imagen ni bundle.
   ```bash
   cp deploy/staging/staging.env.example deploy/staging/staging.env
   ```
2. Construir las imágenes desde el tag de la release (o un commit conocido) y poner sus nombres en `staging.env`:
   ```bash
   git checkout vX.Y.Z && sha=$(git rev-parse --short=7 HEAD)
   docker build --build-arg VERSION=X.Y.Z --build-arg REVISION=$(git rev-parse HEAD) \
     -t auth-staging/auth-server:$sha apps/auth-server
   docker build --build-arg VERSION=X.Y.Z --build-arg REVISION=$(git rev-parse HEAD) \
     -t auth-staging/portal-admin:$sha apps/portal-admin
   ```
3. Crear la CA local y el certificado del nombre DNS interno `db`:
   ```bash
   bash deploy/staging/generate-db-tls.sh
   ```
   El script usa la imagen de PostgreSQL fijada por digest, verifica SAN y pareja de claves, y crea los
   ficheros privados en `deploy/staging/postgres-tls/`. `ca.key` y `server.key` están excluidos de Git;
   PostgreSQL lee `server.key` como `root:999`, modo `0640`. Mantener también la CA y sus claves en la
   copia protegida de configuración.
4. Validar la configuración. Falla con valores vacíos, de ejemplo o débiles, con imágenes que no sean `auth-staging/<servicio>:<commit>` o con
   un issuer que no sea `https://<dominio>/auth-server`:
   ```bash
   python3 scripts/check_staging_env.py deploy/staging/staging.env
   ```
5. Extraer el esquema que valida esa versión. Va dentro de la imagen.
   ```bash
   mkdir -p deploy/staging/initdb
   id=$(docker create "$AUTH_SERVER_IMAGE")
   docker cp "$id:/app/db/schema.sql" deploy/staging/initdb/10-schema.sql
   docker rm "$id"
   ```
   Guardar una contraseña independiente para el rol PostgreSQL `postgres` en
   `deploy/staging/postgres-tls/bootstrap-password`, con acceso restringido. Compose monta el
   secreto solo en PostgreSQL. La inicialización carga el esquema y concede a `AUTH_DB_USERNAME`
   los permisos de ejecución sobre tablas y secuencias. Usar un nombre de rol dedicado, distinto
   de `postgres` y sin prefijo `pg_`.

   En un volumen existente, la inicialización no se repite. Tras la copia de seguridad, crear un
   nuevo rol de ejecución y concederle los permisos del script de inicialización sin volver a
   cargar el esquema. Cambiar las credenciales de auth-server y comprobar la conexión antes de
   retirar el acceso de la cuenta anterior. Conservar su propiedad durante la migración.
6. Arrancar. Los puertos 80 y 443 deben llegar al host para emitir el certificado.
   ```bash
   docker compose -f deploy/staging/compose.yml --env-file deploy/staging/staging.env up -d
   ```
7. Hacer el bootstrap (aplicaciones, cliente `portal-admin-bff` con su secreto, administrador y clave de
   firma) por un canal de confianza y ejecutar las comprobaciones de staging de
   [OPERATIONS.md](../../docs/OPERATIONS.md#comprobaciones-de-staging).

La conexión JDBC usa `sslmode=verify-full` y confía solo en la CA montada en el contenedor. `pg_hba.conf`
rechaza conexiones TCP sin TLS y exige SCRAM en las conexiones TLS. La sonda de salud de auth-server usa
`/actuator/health/readiness`, que incluye la base de datos, la clave de firma y la outbox. Los límites son
auth-server: 2 GiB, 2 CPU y 512 procesos; PostgreSQL: 1 GiB, 1,5 CPU y 256 procesos, sin swap adicional.

## Detrás de un túnel de Cloudflare

Si el servidor ya publica servicios con `cloudflared` (sin abrir 80/443), el TLS lo pone Cloudflare:

Desde la raíz del repositorio, con `STAGING_DOMAIN` y las imágenes configurados en `staging.env`:

```sh
docker compose --env-file deploy/staging/staging.env \
  -f deploy/staging/compose.yml \
  -f deploy/staging/compose.tunnel.yml up -d
```

Caddy escucha solo en `127.0.0.1:${STAGING_TUNNEL_PORT:-18084}` por HTTP y acepta
`X-Forwarded-Proto` únicamente desde redes privadas (el propio `cloudflared` del host). En
Cloudflare Zero Trust se añade un *public hostname* `STAGING_DOMAIN` → `http://localhost:18084`.
Portal y servidor comparten ese único origen, así que basta un hostname.

La red `edge` usa
`10.231.0.0/24` para no chocar con las redes `172.17-31.x` de los runners autoalojados.

## Límites conocidos

- Una sola instancia de auth-server. Las sesiones compartidas y las pruebas de dos nodos son CLU-01..03.
- Las métricas y alertas son OPS-02, la rotación de claves OPS-03 y las pruebas de carga y restauración OPS-05.
- Una copia restaurada puede retroceder revocaciones; antes de iniciar auth-server se debe ejecutar el
  [guard de restauración](../../scripts/restore-invalidate-authentication.sql). Esto fuerza a todas las
  personas a autenticarse de nuevo; los JWT firmados aceptados sin introspección pueden seguir válidos hasta
  su `exp`.
- No se reutiliza ninguna configuración de CI ni de infraestructura antigua.
