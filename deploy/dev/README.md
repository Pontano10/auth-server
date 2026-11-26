# Entorno de desarrollo local ya configurado (P2.17)

Levanta auth-server con PostgreSQL y una aplicación consumidora lista para iniciar sesión, sin pasos
manuales. Pensado para que un consumidor (p. ej. STARGOLD) arranque su *walking skeleton* contra el
servidor real. **Solo desarrollo**: datos ficticios, HTTP en `127.0.0.1`, secretos conocidos.

```bash
docker compose -f deploy/dev/compose.yml up --build      # http://localhost:9000/auth-server
docker compose -f deploy/dev/compose.yml down -v         # borra todo (siembra incluida)
```

## Qué siembra

`semilla.mjs` traduce documentos de configuración oficiales (por defecto
[`config/apps/marketplace.json`](../../config/apps/marketplace.json)) a filas, con el mismo
significado que la importación del portal ([TRANSFERENCIA_CONFIGURACION.md](../../docs/TRANSFERENCIA_CONFIGURACION.md)):

- aplicación `GLOBAL`, su audiencia de administración y `superadmin-dev`;
- cada aplicación del documento: roles, audiencias, clientes (con su marca de cliente propio), marca
  del login y registro abierto;
- un usuario de prueba por rol, `<app>-<rol>` (p. ej. `marketplace-platform-admin`), con el correo
  verificado `<usuario>@example.test`;
- una clave de firma RS256 cifrada y los secretos del servidor (`AUTH_KEY_ENCRYPTION_KEY`,
  `AUTH_AUDIT_PEPPER`), leídos por *configtree*.

La contraseña de los usuarios y el secreto de los clientes confidenciales son **aleatorios** en cada
siembra y solo quedan en `usuarios.txt` del volumen (permisos `0600`): así, una semilla cargada por
error fuera de desarrollo no deja un superadministrador con una contraseña publicada. Se fijan con
`DEV_USERS_PASSWORD` y `DEV_CLIENT_SECRET`, o se usan los valores fijos de siempre (`Dev-Local-2026!` y
`dev-client-secret-0123456789-local`) con `DEV_FIXED_CREDENTIALS=1`. El servicio `seed` usa Node 24, que
calcula Argon2id; con un Node sin Argon2id se usan los valores fijos y se avisa.

`initdb` solo se ejecuta al crear la base: tras actualizar a una versión con migraciones nuevas, borra
el volumen (`docker compose down -v`) y vuelve a levantar.

Lo que la siembra no traduce se rechaza con un mensaje: políticas de endpoints y atributos (usa la
importación del portal). El webhook de eventos se omite con un aviso: su secreto no viaja y se activa
desde el portal.

## Variables

| Variable | Por defecto | Para qué |
|---|---|---|
| `DEV_CONFIG` | `config/apps/marketplace.json` | Documentos a sembrar (separados por espacio, rutas del repo) |
| `DEV_PORT` | `9000` | Puerto en `127.0.0.1` |
| `DEV_ISSUER_ORIGIN` | `http://localhost:9000` | Origen del emisor (`/auth-server` se añade) |
| `DEV_ALLOWED_ORIGINS` | `http://localhost:4200` | CORS del frontend de la aplicación |

Back-Channel Logout o el webhook hacia la aplicación local exigen HTTPS y una IP autorizada
([BACKCHANNEL_LOGOUT.md](../../docs/BACKCHANNEL_LOGOUT.md)); se añaden en un
`compose.override.yml` con `SPRING_APPLICATION_JSON`, por ejemplo
`{"oidc":{"backchannel":{"destinations":{"[https://bcl-proxy:8443]":["172.28.0.10"]}}}}`.

## Uso desde otro repositorio

El consumidor puede incluir este fichero en su propio compose (`include:` de Compose) o llamar a la
siembra con su documento: `node ../auth-server/deploy/dev/semilla.mjs <salida> <documento.json>`.
Mantener la definición en `config/apps/` evita que la siembra del consumidor se desalinee.

## Verificado

Local (25-11-2026, PostgreSQL 16 y el JAR, sin Docker): esquema + siembra cargan sin errores; con
`marketplace-user`, `authorize` → login → código sin pantalla de consentimiento (cliente propio) →
`/token` con el secreto de desarrollo; el token lleva `aud` = `marketplace-api`. **No probado aquí**:
el `docker compose` completo (las sesiones en la nube no tienen Docker).
