# Staging de referencia (OPS-01)

Pila mínima y reproducible para un staging con issuer público:

- `proxy`: Caddy, con HTTPS automático para `STAGING_DOMAIN`, cuerpo máximo de 64 KB y HSTS.
- `auth-server` y `portal-admin`: imágenes de GHCR fijadas por digest.
- `db`: PostgreSQL 18.6 en una red interna sin salida.

El origen público es único, como en producción: `https://<dominio>/auth-server/`. auth-server solo confía
en `X-Forwarded-*` cuando la petición viene de la IP fija del proxy (`AUTH_TRUSTED_PROXIES`, SEC-01).

No se ha desplegado en ningún servidor: es la infraestructura de referencia para el entorno que se elija.

## Despliegue

La variante de túnel usa `!override` y requiere Docker Compose v2.24.4 o posterior.

1. Copiar la configuración y rellenarla desde el gestor de secretos del entorno. `staging.env` está en
   `.gitignore` y no forma parte de ninguna imagen ni bundle.
   ```bash
   cp deploy/staging/staging.env.example deploy/staging/staging.env
   ```
2. Elegir las versiones por digest. El job `image` publica el digest de cada imagen en el resumen del run;
   también se obtiene con `docker buildx imagetools inspect ghcr.io/construk/auth-server:<versión>`. Comprobar
   que la etiqueta `org.opencontainers.image.revision` de la imagen es el commit esperado.
3. Validar la configuración. Falla con valores vacíos, de ejemplo o débiles, con imágenes sin digest o con
   un issuer que no sea `https://<dominio>/auth-server`:
   ```bash
   python3 scripts/check_staging_env.py deploy/staging/staging.env
   ```
4. Extraer el esquema que valida esa versión. Va dentro de la imagen.
   ```bash
   mkdir -p deploy/staging/initdb
   id=$(docker create "$AUTH_SERVER_IMAGE")
   docker cp "$id:/app/db/schema.sql" deploy/staging/initdb/10-schema.sql
   docker rm "$id"
   ```
5. Arrancar. Los puertos 80 y 443 deben llegar al host para emitir el certificado.
   ```bash
   docker compose -f deploy/staging/compose.yml --env-file deploy/staging/staging.env up -d
   ```
6. Hacer el bootstrap (aplicaciones, cliente `portal-admin-bff` con su secreto, administrador y clave de
   firma) por un canal de confianza y ejecutar las comprobaciones de staging de
   [OPERATIONS.md](../../docs/OPERATIONS.md#comprobaciones-de-staging).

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

Sin acceso al registro, las imágenes pueden construirse en el propio host desde un commit conocido
(`auth-staging/auth-server:<sha>`, `auth-staging/portal-admin:<sha>`) y validarse con
`python3 scripts/check_staging_env.py --local-images staging.env`. La red `edge` usa
`10.231.0.0/24` para no chocar con las redes `172.17-31.x` de los runners autoalojados.

## Límites conocidos

- La cuenta creada por la imagen de PostgreSQL es superusuario. Para un entorno compartido, crear una cuenta
  propietaria sin superusuario y cargar el esquema con ella, como indica OPERATIONS.md.
- Una sola instancia de auth-server. Las sesiones compartidas y las pruebas de dos nodos son CLU-01..03.
- Las métricas y alertas son OPS-02, la rotación de claves OPS-03 y las pruebas de carga y restauración OPS-05.
- No se reutiliza ninguna configuración de CI ni de infraestructura antigua.
