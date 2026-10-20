# Avance OPS-01: despliegue reproducible de staging (20-10-2026)

## Qué se ha hecho

- [deploy/staging](../../deploy/staging/README.md) es la pila de referencia:
  - Caddy con HTTPS automático, HSTS y cuerpo máximo de 64 KB;
  - auth-server y portal-admin fijados por digest;
  - PostgreSQL 18.6 en una red interna.
- El origen público es único (`https://<dominio>/auth-server/`) y el proxy tiene una IP fija. Es la única
  que puede fijar `X-Forwarded-*` (`AUTH_TRUSTED_PROXIES`, SEC-01).
- `scripts/check_staging_env.py` valida la configuración antes de arrancar. Rechaza:
  - valores vacíos o de ejemplo;
  - imágenes sin digest;
  - un issuer que no sea HTTPS sobre el dominio de staging;
  - orígenes comodín o HTTP;
  - una clave de cifrado que no sea de 32 bytes, y pepper o secretos cortos.

  Solo imprime nombres de variables, nunca valores. Lo cubren 8 tests (`scripts/tests/test_check_staging_env.py`).
- Las credenciales viven en `deploy/staging/staging.env`, que está en `.gitignore` y no entra en imágenes
  ni bundles.
- Procedencia: se despliega por digest, se comprueba la etiqueta OCI `revision` y se usa el esquema que
  trae la misma imagen.
- `docker compose config` valida la definición. No se ha desplegado en ningún servidor.

## Pendiente

- Elegir el entorno real (dominio y host) y desplegarlo. Las pruebas de carga, contingencia y restauración
  son de OPS-05.
- Cuenta de base de datos sin superusuario para un entorno compartido (documentado en el README).
- Atestaciones firmadas de procedencia de las imágenes: no se han añadido.
