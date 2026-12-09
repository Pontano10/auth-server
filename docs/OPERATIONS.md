# Operación y actualización

Estado actualizado el 22 de octubre de 2026. OPS-05 validó el entorno de staging del propietario; el servicio sigue en preproducción y los resultados no acreditan aceptación de producción. El [estado vivo del plan](PLAN_ACCION_ESTADO.md) y el [dossier de aceptación](security/ACCEPTANCE_DOSSIER_2026-10-22.md) registran alcance y límites.

## Preparación de una instalación

1. Crear una base vacía en PostgreSQL, propiedad de la cuenta del servicio (sin superusuario), y cargar `db/schema.sql` con esa cuenta. No importar el volcado privado ni ejecutar SQL de auditorías históricas.
2. Exportar las variables de `.env.example` y conservar los secretos en el gestor del entorno. Hibernate valida el esquema, sin alterarlo.
3. Realizar el bootstrap de aplicaciones, roles, clientes y administrador por un canal de confianza. Registrar redirects exactos, grants permitidos, scopes y audiencias; un cliente público exige PKCE S256.
4. Crear una clave de firma activa y publicada. Usar RS256 como configuración inicial interoperable; acordar cualquier otro algoritmo con los clientes que lo consuman.
5. Ejecutar las comprobaciones de Java, PostgreSQL, portal y navegador antes de publicar el artefacto.

El proyecto no está en producción y no mantiene compatibilidad de lectura con datos antiguos. Los SQL de las revisiones previas se conservan exclusivamente como evidencia. El usuario habitual del servicio no necesita permisos para modificar el esquema.

## Despliegue en el VPS de pruebas

En el VPS hay **tres proyectos Docker independientes**. Cada uno tiene un único dueño y un único script; un `compose up` de uno no puede ver ni recrear los contenedores de otro.

| Qué | Proyecto | Dónde vive la configuración | Cómo se despliega | Quién |
| --- | --- | --- | --- | --- |
| auth-server + portal | `auth-server` | este repo, `deploy/vps/compose.yaml`; datos y secretos en `~/auth-server-datos` | `deploy/vps/desplegar-auth.sh` | este repo |
| PostgreSQL compartido | `infra-db` | este repo, `deploy/vps/db/compose.yaml`; datos y secretos en `~/infra-db` | `deploy/vps/desplegar-db.sh` (casi nunca) | este repo |
| ConsBonela Gestión | `gestion` | repo de Gestión, `despliegue/compose.yaml` | `despliegue/actualizar.sh` | repo de Gestión |

Cada aplicación (auth-server, Gestión, Residencia, STARGOLD, AFORIA, custodia) llega a la base por **su propia red** `red-db-<aplicación>` (subred fija `172.31.N.0/24`, la crea `desplegar-db.sh`), donde solo están ella y `postgres`: una aplicación no ve a las demás. Además `~/infra-db/tls/pg_hba.conf` solo deja entrar a cada usuario a su base y desde su subred. El volumen de datos de Postgres es `consbonela-gestion_datos`, el de siempre.

| Red | Subred | Usuario y base admitidos |
| --- | --- | --- |
| `red-db-auth` | 172.31.1.0/24 | `authserver` → `auth` |
| `red-db-gestion` | 172.31.2.0/24 | `consgest` → `consgest` |
| `red-db-residencia` | 172.31.3.0/24 | `residencia` → `residencia` |
| `red-db-stargold` | 172.31.4.0/24 | `marketplace_app`, `marketplace_migrator` → `marketplace` |
| `red-db-aforia` | 172.31.5.0/24 | `aforia_app`, `aforia_migrador` → `aforia` |
| `red-db-custodia` | 172.31.6.0/24 | `custodia` → `custodia` |
| `red-db-admin` | 172.31.9.0/24 | cualquiera (solo el puente de administración) |

**Añadir una red a postgres sin reiniciarlo:** crear la red como en `desplegar-db.sh` y conectarla en caliente con `docker network connect --alias postgres red-db-<app> infra-db-postgres-1` (el compose ya la lista para el siguiente recreado). **`pg_hba.conf` se edita en el sitio** (`cat nuevo > ~/infra-db/tls/pg_hba.conf` o un editor que escriba sobre el mismo fichero), nunca con `sed -i` ni `mv`: el contenedor monta ese fichero suelto y, si cambia el inodo, sigue viendo el antiguo hasta que se recrea; después, `select pg_reload_conf()` y comprobar `pg_hba_file_rules` dentro del contenedor. Así ocurrió con la línea de custodia el 03-12-2026, que entra en el siguiente reinicio de `infra-db`.

**IP real del cliente.** cloudflared entra por el puerto publicado, así que Tomcat ve como origen la pasarela de la red (`172.31.1.1` para auth-server). `AUTH_TRUSTED_PROXIES` confía solo en ella; con `(?!)` todos los clientes compartirían esa IP y los límites por IP serían globales.

### Conectarse a la base con HeidiSQL

El servicio `puente` de `infra-db` reenvía `127.0.0.1:15432` del VPS a `postgres:5432` por `red-db-admin`. Solo escucha en el loopback del VPS, así que se usa con túnel SSH. En HeidiSQL: tipo *PostgreSQL (SSH tunnel)*; pestaña *SSH*: host `infraestructura-ia` (o su IP), puerto 22, usuario y clave privada SSH, puerto local libre (p. ej. 15432); pestaña *Ajustes*: host `127.0.0.1`, puerto `15432`, usuario `postgres` (o el de la base) y su contraseña (Bitwarden). En *SSL* activa SSL y, si quieres verificar el servidor, usa `~/infra-db/tls/ca.crt` como CA. La conexión exige TLS y contraseña igualmente.

Hay tres formas de lanzar el despliegue de auth-server, siempre el mismo script:

```bash
# 1. En el servidor
~/auth-server/deploy/vps/desplegar-auth.sh              # main, portal, copia de la base auth, esquema y recreado
~/auth-server/deploy/vps/desplegar-auth.sh --sin-copia
~/auth-server/deploy/vps/desplegar-auth.sh --sin-traer  # usa el árbol tal como está
~/auth-server/deploy/vps/desplegar-auth.sh volver       # imagen y portal anteriores
#   Tras `volver` a una versión anterior al 17-11-2026, esa versión marca DEAD (y vacía) los eventos
#   de outbox que no conoce (APP_USER_EVENT, SELF_REGISTRATION_REQUEST): se pierden. Quien pidió el
#   alta debe pedirla otra vez y las aplicaciones reconcilian con users.read. Desde esta versión, un
#   tipo desconocido espera (5 min, hasta 7 días) en vez de morir.
#   Tras `volver` a una versión anterior a la política de MFA unificada (P2.25, docs/MFA.md), esa
#   versión solo lee «MFA obligatorio» (que sigue al día): se ignoran la lista de métodos, el nivel
#   mínimo, los factores seguidos y las exigencias por rol, así que el MFA vuelve a aceptar
#   cualquier método. Al volver a desplegar la versión nueva, todo se aplica de nuevo.
#   La versión nueva manda con su tabla de política: un cambio de «MFA obligatorio» hecho
#   mientras se estuvo en la versión anterior se revisa en la vista de MFA tras volver a desplegar.
#   Tras `volver` a una versión anterior a DPoP y PAR (28/29-11-2026), esa versión no lee
#   `dpop_jkt` ni las exigencias por cliente: los tokens ligados funcionan como Bearer hasta
#   caducar, las renovaciones salen sin ligar y PAR deja de exigirse. Si algún cliente exigía
#   DPoP, valorar si ese periodo (la vida de sus tokens) es aceptable antes de usar `volver`.
#   Tras `volver` a una versión anterior a P2.27, no se generan eventos de roles (`role.*`,
#   `group.*`): los receptores que los esperan reconcilian con la API de máquina al regresar.

# 2. Desde el PC (hace ssh y pide confirmación)
scripts/desplegar.sh        # o scripts/desplegar.ps1 en Windows

# 3. Desde GitHub: Actions > Desplegar > Run workflow (entorno `produccion`, a mano)
```

Nada se despliega solo al fusionar. El workflow necesita el entorno `produccion` con revisores y los secretos `DEPLOY_SSH_HOST`, `DEPLOY_SSH_USER`, `DEPLOY_SSH_KEY` y `DEPLOY_SSH_KNOWN_HOSTS`.

Qué hace `desplegar-auth.sh`: toma un cerrojo (no hay dos despliegues a la vez), avanza `main` (solo fast-forward), compila el portal desde `apps/portal-admin` en un contenedor Node y lo guarda por commit en `~/auth-server-datos/portal/<commit>` (`actual` y `anterior` son enlaces), copia la base `auth`, aplica las migraciones nuevas `apps/auth-server/db/20*.sql` (cada una una sola vez, anotada en `oidc_migracion_aplicada`; la primera vez se anotan las existentes como ya aplicadas) y después `schema.sql`, reconstruye y recrea solo `auth-server`. La etiqueta `auth-server:anterior` solo cambia si la imagen es distinta. Al terminar **falla** si el contenedor no es del proyecto `auth-server`, no monta el portal del commit o sirve un `main-*.js` que no está en él.

Ficheros en `~/auth-server-datos` (fuera de Git): `.env` (plantilla `deploy/vps/.env.ejemplo`), `auth-server-local.yml`, `postgres-ca.crt`, `copias/` y, opcional, `compose.local.yaml`: un fichero Compose con ajustes propios de este servidor que `desplegar-auth.sh` aplica encima de `deploy/vps/compose.yaml` en cada despliegue (y en `volver`), y que `respaldar.sh` incluye en el manifiesto. Hoy añade `http://localhost:4200` a `OIDC_ALLOWED_ORIGINS` para desarrollar en local aplicaciones que usan este auth-server; al ser un entorno de pruebas se acepta, pero no debe copiarse a una instalación de producción. En `~/infra-db`: `.env` (plantilla `deploy/vps/db/.env.ejemplo`), `crear-bases.sh`, `tls/` y `copias/`.

### Registro del despliegue del 01-12-2026

Por orden de Cons, desplegado `main` en `e907021` (antes `c6b8366`, 33 commits) mediante `deploy/vps/desplegar-auth.sh`. Incluye el [PR #253](https://github.com/construk/auth-server/pull/253) (revisión de seguridad: red `red-db-auth`, IP real con `AUTH_TRUSTED_PROXIES=172\.31\.1\.1`, `X-Forwarded-Host` ignorada, contenedor de solo lectura sin capacidades, PostgreSQL 18.7, imagen base JRE actualizada e IPv6 contada por su /64 en los límites) y lo que ya estaba en `main` sin desplegar (#238, DA-41, DA-42, DA-43). CI del PR #253 en verde (16 comprobaciones correctas, 1 omitida).

El script creó `~/auth-server-datos/copias/auth-20261201T225612Z.dump`, no encontró migraciones nuevas, aplicó el esquema repetible y recreó solo auth-server. Contenedor `healthy` en `red-db-auth`, solo lectura, `cap_drop: ALL` y `no-new-privileges`; el `.jar` contiene `ClientAddressKey`; sin errores en el registro. Discovery, login y portal (`e907021`, `main-FHPPGDNR.js`) responden 200 en el dominio público, y el inicio de sesión de Residencia, Gestión, STARGOLD y AFORIA redirige a `/authorize` y llega a `login.html`. Sin prueba manual con sesión real.

Vuelta atrás: `deploy/vps/desplegar-auth.sh volver` (imagen y portal anteriores; sin cambios de esquema que retirar).

### Registro del despliegue del 27-11-2026

Por orden de Cons, desplegado el registro con nombre de acceso y nombre personal separados: [PR #225](https://github.com/construk/auth-server/pull/225), commit `24ab62c` (antes `b8694ff`), mediante `deploy/vps/desplegar-auth.sh`. La [CI del PR](https://github.com/construk/auth-server/actions/runs/46065288740) y la construcción de imágenes terminaron en verde: 1 466 pruebas del servidor, sin fallos ni errores (6 omitidas por la suite), puerta de cobertura, análisis estático, seguridad, SDK, consumidores, portal, PostgreSQL y los cuatro grupos de navegador. Revisión de seguridad, contratos, técnica y UX sin hallazgos graves o medios pendientes.

El script creó `~/auth-server-datos/copias/auth-20261127T215822Z.dump`, aplicó `2026-12-03_nombres_de_registro.sql` y recreó únicamente auth-server. Contenedor `healthy`, portal `24ab62c` con `main-WQNJKS3P.js`; discovery, login, invitación y portal comprobados con HTTP 200 en el dominio público. El login muestra «Nombre de usuario» y la invitación «Nombre y apellidos (opcional)». Sin prueba manual con sesión real ni certificación de conformidad OIDC.

Vuelta atrás: `deploy/vps/desplegar-auth.sh volver`, que conserva la imagen y el portal anteriores; la migración solo añade dos columnas opcionales y es compatible con la versión previa. Para retirar también las columnas, restaurar la copia previa según el procedimiento de recuperación.

### Migración desde el proyecto único antiguo

Se hace una sola vez con `deploy/vps/migrar-a-tres-proyectos.sh preparar` (copia las bases y crea los ficheros, sin parar nada) y después `migrar` (para el proyecto antiguo, arranca `infra-db` sobre el mismo volumen y `auth-server`, y retira los contenedores antiguos sin borrar el volumen). Si se corta a mitad se puede volver a ejecutar `migrar`: es reanudable. Gestión se arranca después con su compose nuevo. Vuelta atrás: `docker compose -p consbonela-gestion -f compose.antiguo.yaml up -d` en Gestión (mismo volumen) tras parar los proyectos nuevos; las copias `*-previa-*.dump` están en `~/infra-db/copias`.

### Copias de seguridad en el VPS

Qué se recupera desde Git: código, compose, Dockerfiles, scripts, esquema y documentación. Qué solo se recupera con copia: los datos de las bases `auth`, `consgest` y `residencia`, los secretos (`.env` de cada proyecto, entre ellos `AUTH_KEY_ENCRYPTION_KEY`, sin la cual no se descifran las claves de firma), los certificados de la base (incluida `ca.key`) y `auth-server-local.yml`. Los secretos críticos también deben estar en el gestor de contraseñas, fuera del servidor.

`deploy/vps/respaldar.sh` es el único punto de copia de los proyectos (infra-db, auth-server, Gestión, Residencia, AFORIA y custodia):

| Orden | Qué hace |
| --- | --- |
| `respaldar.sh db` | Volcado de `auth`, `consgest`, `residencia` y, si existen en el servidor, `aforia` y `custodia` en `~/infra-db/copias`, verificado con `pg_restore --list`, con retención (14 por base). Con custodia desplegada (`~/custodia/despliegue/vps/.env`), llama además a su `respaldar.sh s3`, que deja en `~/custodia-datos/copias` un `.tar` con los objetos de su SeaweedFS y su SHA-256. Escribe `copias/ULTIMA_OK` solo si todo salió bien; esa marca, que solo contiene la fecha UTC, queda legible por el usuario no privilegiado de Gestión. |
| `respaldar.sh manifiesto` | Lista los ficheros a subir fuera del servidor: último volcado de cada base, `.env`, certificados y configuración de infra-db, auth-server, Gestión y Residencia (`~/residencia-gestion/despliegue/.env` y `compose.yaml`); de custodia, su `.env`, `compose.yaml` y `clamd.conf`, la clave maestra cifrada (`~/infra-db/copias/custodia-clave-maestra.enc`) y el último `.tar` de SeaweedFS con su `.sha256`. |
| `respaldar.sh estado` | Falla si el último volcado verificado tiene más de 26 h. Lo usa la monitorización. |
| `respaldar.sh verificar-ficheros <carpeta> [inventario]` | Comprueba con SHA-256 que una copia restaurada de los ficheros de Residencia coincide con su inventario (por defecto, `~/infra-db/copias/ficheros-residencia.sha256`). |

**Ficheros de Residencia** (escaneados del expediente: DNI, internamiento, dependencia; datos personales y de salud). Si existe `~/residencia-gestion/despliegue/ficheros` (otra ruta con `RESIDENCIA_FICHEROS_DIR`), `respaldar.sh db` escribe después de los volcados su inventario (`copias/ficheros-residencia.sha256`, ruta relativa y SHA-256 de cada fichero) y un resumen (`copias/ficheros-residencia.resumen`: fecha, número de ficheros y bytes), y el manifiesto añade **cada fichero por separado** (la copia externa, `consbonela_backup.py` en `~/infraestructura-ia`, solo admite ficheros regulares no vacíos y aborta la copia entera si recibe una carpeta o un fichero vacío: así falló la copia del 28-11-2026) y esos dos ficheros, solo cuando hay al menos un escaneado. Los ficheros vacíos no se inventarían ni se copian. Restic los sube cifrados y deduplicados con la misma retención que el resto; como los ficheros solo se añaden, cada noche solo viaja lo nuevo. Si la carpeta existe pero algún fichero no se puede leer (permisos del contenedor), `db` deja bien los volcados y `ULTIMA_OK`, pero termina en rojo para que se vea. Prueba de restauración (requisito para activar `RESIDENCIA_FICHEROS_ACTIVO` en Residencia): restaurar con Restic el último snapshot en una carpeta temporal y ejecutar `deploy/vps/respaldar.sh verificar-ficheros <temporal>/home/juan/residencia-gestion/despliegue/ficheros <temporal>/home/juan/infra-db/copias/ficheros-residencia.sha256`; debe decir «Copia restaurada correcta» con el mismo número de ficheros que el resumen. Borrar la carpeta temporal al terminar: contiene datos de salud.

El trabajo nocturno de copias del servidor (03:15 Europe/Madrid, hora de poco uso) llama a `respaldar.sh db`, sube el resultado de `respaldar.sh manifiesto` con Restic a Google Drive y aplica la retención de Restic (diaria 7, semanal 4) para no llenar el espacio. La copia externa falla en rojo si cualquiera de los pasos falla; un «Backup completed» solo es válido si la subida a Drive también terminó bien.

Restauración: parar `auth-server` y `gestion`; con `infra-db` en marcha, `docker exec -i infra-db-postgres-1 pg_restore -U postgres -d <base> --clean --if-exists < <volcado>`; recuperar los `.env` y certificados en `~/infra-db`, `~/auth-server-datos` y el `despliegue/` de Gestión y de Residencia (con su carpeta `ficheros/`, comprobada con `verificar-ficheros`); arrancar con los scripts de cada proyecto; después aplicar el guard de revocación descrito arriba. La prueba de restauración completa se hace tras cada cambio de estructura y se anota aquí con fecha.

## Exportar e importar configuración

Solo para superadmin, en **Aplicaciones** del portal (o por API: `GET /admin/superadmin/config/export` y `POST /admin/superadmin/config/import`).

- **Qué incluye:** aplicaciones, roles, audiencias con sus endpoints y roles, y clientes (URIs, scopes, grants, TTL, MFA, formato de token, claves públicas) con las audiencias asignadas.
- **Qué no incluye:** secretos de clientes, usuarios, claves de firma, tokens ni sesiones.
- **Vista previa:** importar sin `aplicar=true` ejecuta todo con las mismas validaciones y lo deshace; devuelve qué se crearía o actualizaría. Importar de nuevo una exportación no cambia nada. Si el documento endurece el MFA y deja cuentas sin entrar, aplicar responde `409 mfa_policy_affects_accounts` hasta pasar `aceptarAfectadas` (ver [TRANSFERENCIA_CONFIGURACION.md](TRANSFERENCIA_CONFIGURACION.md)). Tras una vuelta atrás (`volver`), la versión anterior ignora sin avisar `mfaPolicy` y `loginMethods` de un documento exportado después.
- **Aplicar:** crea y actualiza, nunca borra (un rol o cliente que falte en el documento se conserva). Requiere autenticación reciente y queda en la auditoría como `IMPORT_CONFIG`, además de las acciones normales de cada cambio. Si algo falla, no se aplica nada.
- **Secretos:** un cliente confidencial nuevo necesita su secreto en `secretos` (`{"client_id": "..."}`); los clientes que ya existen conservan el suyo.
- **Uso típico:** copiar la configuración de pruebas a otra instalación, o guardar una copia legible antes de un cambio grande. No sustituye a la copia de la base de datos.

## Secretos y cifrado

`AUTH_KEY_ENCRYPTION_KEY` debe contener exactamente 32 bytes aleatorios en Base64. `AUTH_AUDIT_PEPPER` debe ser un secreto aleatorio independiente, de al menos 32 caracteres. Un ejemplo de generación en PowerShell, sin imprimir los valores:

```powershell
$env:AUTH_KEY_ENCRYPTION_KEY = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$env:AUTH_AUDIT_PEPPER = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
```

La generación del ejemplo no persiste secretos para un servicio: almacenarlos en el gestor de secretos del entorno y respaldarlos de forma protegida. Todas las instancias deben usar la misma clave de cifrado. Cambiarla sin recifrar el material existente impide firmar tokens.

Las claves privadas se almacenan con AES-256-GCM, IV aleatorio y autenticación del contenido. La firma rechaza una clave almacenada sin cifrar. Se conserva esta operación administrativa explícita para reparar material importado antes de activarlo:

```text
POST /auth-server/admin/superadmin/keys/encrypt-existing
Authorization: Bearer <access token de superadmin para GLOBAL_ADMIN>
```

La operación cifra todos los PEM antiguos en una transacción, conserva las claves públicas y registra el número convertido. Repetirla no toca los registros que ya están cifrados con la clave actual. Se verifica por prueba de integración, pero no se ha ejecutado en la base real.

### Rotación de la clave de firma (OPS-03)

1. Crear la clave nueva publicada sin activar (`POST /admin/superadmin/keys` con `published: true`,
   `activate: false`). Los clientes la ven en el JWKS antes de que firme nada; esperar a que caduque su
   caché del JWKS.
2. Activarla (`PUT /admin/superadmin/keys/{kid}/active`). La anterior deja de firmar y guarda
   `deactivatedAt`.
3. La anterior sigue publicada. `GET /admin/superadmin/keys` muestra `retirableAt`: `deactivatedAt` más
   la vida más larga de un token firmado de cualquier cliente (ID token o access token) más 60 s de
   margen. Despublicarla antes responde 409; después, `PUT .../published` con `false`.

Las claves que ya estaban inactivas al añadir `deactivated_at` empiezan su ventana en ese momento.

### Rotación de la clave de cifrado (OPS-03)

Cada valor cifrado lleva el id de su clave (`enc:v2:<id>:...`; los anteriores, `enc:v1:`, pertenecen al id
`v1`). Para rotar:

1. Generar una clave nueva y desplegar con `AUTH_KEY_ENCRYPTION_KEY=<nueva>`,
   `AUTH_KEY_ENCRYPTION_KEY_ID=<id nuevo>` y la anterior en
   `AUTH_PREVIOUS_KEY_ENCRYPTION_KEYS=<id anterior>:<anterior>` (varias, separadas por comas). Todas
   las instancias a la vez.
2. Llamar a `POST /auth-server/admin/superadmin/keys/rewrap` (alias de `encrypt-existing`, con step-up).
   Recifra las claves de firma con la clave nueva en una sola transacción. Si alguna no se puede abrir,
   no cambia nada y responde 409 con el `kid` afectado.
3. Esperar a que el outbox quede vacío (`auth_outbox_events{status="pending"}` a 0): sus mensajes
   pendientes siguen cifrados con la clave anterior.
4. Quitar la clave anterior de `AUTH_PREVIOUS_KEY_ENCRYPTION_KEYS` y conservar su copia de seguridad
   protegida mientras haya copias de la base cifradas con ella.

La readiness pasa a DOWN si la clave de firma activa no se puede abrir con las claves configuradas
(clave equivocada, falta la anterior o acceso denegado al gestor de secretos), antes del primer token
fallido. Una clave mal formada o un id repetido impiden arrancar.

Los secretos pueden llegar como variables de entorno o como un fichero por variable en
`AUTH_SECRETS_DIR` (por defecto `/run/secrets/`), que es como los escriben Docker/Kubernetes secrets o
un agente de Vault: `/run/secrets/AUTH_KEY_ENCRYPTION_KEY`, `/run/secrets/AUTH_DB_PASSWORD`, etc.

El cifrado no revoca una clave que ya haya quedado expuesta. Si el volcado local o las configuraciones antiguas se han compartido, rotar las credenciales y claves afectadas como operación del entorno. La retirada de claves públicas sigue la rotación de la clave de firma descrita abajo.

## Tokens y sesiones

SES-03 requiere READ_COMMITTED para emisión, cuenta y revocación. `application.yml` fija `spring.datasource.hikari.transaction-isolation=TRANSACTION_READ_COMMITTED`; mantenerlo también si se sustituye el datasource. Una transacción externa con otro aislamiento se rechaza antes de modificar el sujeto. HTTP 503 con `temporarily_unavailable` y `Retry-After: 1` indica indisponibilidad temporal; el llamador debe terminar su transacción fallida y repetir la operación completa en una transacción admitida, respetando uso único y rotación. Los errores no exponen detalles SQL. Ver [ADR 0004](adr/0004-barreras-revocacion-y-aislamiento.md).

Los access tokens, refresh tokens y códigos se almacenan como `sha256:<digest>`. Su digest no puede presentarse como bearer y los valores sin digest no se recuperan como credenciales. Los ID tokens son JWT firmados; el formato del access token se resuelve por cliente, aplicación y configuración global, según `OIDC_CONFIGURATION.md`.

El techo de JWT de acceso es `OIDC_JWT_ACCESS_TOKEN_MAX_LIFETIME_SECONDS=300` por defecto, configurable entre 60 y 3.600 s. La vida emitida es el mínimo con el TTL de cliente; OPAQUE conserva su TTL. Cambiar el techo o formato no modifica tokens anteriores. Para acciones privilegiadas, el [ADR 0003](adr/0003-perfil-oidc-politicas-y-limites.md) exige introspección por petición y ausencia de cachés positivas; el OP ya comprueba estado online, mientras la configuración de consumidores externos y el step-up por acción siguen en sus tareas. La cota de JWT local incluye la tolerancia de reloj del consumidor y no equivale a revocación push.

Los clientes deben serializar la renovación. Reutilizar un refresh anterior revoca exclusivamente su familia; la rotación conserva la expiración original. La raíz de cada familia debe conservarse hasta esa expiración para coordinar sus operaciones concurrentes.

### Estado compartido (CLU-01)

El starter JDBC activa Spring Session sobre la misma base PostgreSQL que usa auth-server. Las tablas `SPRING_SESSION`, `SPRING_SESSION_ATTRIBUTES`, `auth_bff_capacity_guard`, `auth_bff_session`, `auth_bff_login_transaction`, `auth_rate_limit_bucket` y `auth_rate_limit_capacity_guard` forman parte de `db/schema.sql`; el arranque no crea ni altera el esquema (`spring.session.jdbc.initialize-schema=never`). Boot 4 selecciona el proveedor por auto-configuración, no por `spring.session.store-type`. El perfil local y las pruebas excluyen esa auto-configuración y usan las sesiones servlet de una instancia, junto con `AUTH_SHARED_STATE_MODE=memory`.

Spring Session conserva las sesiones OP por identificador. Cada atributo serializable se cifra con AES-GCM y contexto autenticado, incluye versión `auth-session-attribute:v1`, se limita a 1 MiB y se deserializa con un filtro de profundidad/referencias y paquetes permitidos. El índice `PRINCIPAL_NAME` se desactiva para no escribir nombres de usuario en claro. El estado BFF y los secretos de la transacción OAuth se cifran mediante AES-GCM versionado y ligados al hash de su cookie/ID. Las altas BFF y de transacciones se serializan con filas independientes de `auth_bff_capacity_guard` antes de comprobar los máximos, evitando rebasarlos bajo concurrencia. Mantener la misma clave de cifrado y una versión de aplicación compatible en todas las instancias; errores de versión/cifrado fallan en cerrado. La afinidad no es necesaria para estos tres almacenes, pero CLU-02/03 siguen siendo requisitos antes de desplegar varias instancias.

Los buckets de limitación contienen solo pseudónimos HMAC con separación de dominio. El máximo por defecto es 100.000 claves (`AUTH_SHARED_STATE_RATE_LIMIT_MAX_KEYS`); las claves caducadas se limpian cada minuto y las creaciones se serializan con una fila guard. Al llenarse, un bucket nuevo se rechaza con 429 y los ya existentes conservan su presupuesto. Si PostgreSQL no responde, el filtro devuelve `503`, `Retry-After: 1` y `Cache-Control: no-store`; nunca cambia a memoria local. Mantener TLS `verify-full`, la CA de solo lectura y permisos limitados al usuario de aplicación. Para rotar la clave de cifrado, conservar la anterior en `AUTH_PREVIOUS_KEY_ENCRYPTION_KEYS` hasta que los datos estén reescritos o hayan caducado; si se retira antes, las sesiones BFF afectadas fallan cerradas y requieren autenticación nueva.

Desde DA-28, las sesiones nuevas del BFF reciben por HTTP los tiempos del perfil de su cliente; los clientes con TTL antiguos y las sesiones previas mantienen los tiempos de entorno. Aplicar `2026-12-04_inactividad_bff_por_sesion.sql` antes de arrancar esta versión: añade `idle_expires_at`, sin modificar sesiones ni tokens existentes. Una vuelta atrás conserva la columna, pero vuelve a aplicar los límites de entorno y puede pedir un nuevo login. Ver [Seguridad de sesión](SESSION_SECURITY.md#bff-del-portal-y-transferencia).

El inicio de sesión del BFF limita 20 solicitudes por minuto y por IP en un bucket compartido. Cada transacción pendiente conserva un HMAC de la IP de origen; se admiten como máximo 32 pendientes por origen y 10.000 en total. El límite por origen devuelve 429 con `Retry-After: 60`; la capacidad global agotada devuelve 503 con `Retry-After: 1`. Las transacciones antiguas siguen siendo consumibles durante su vigencia de diez minutos tras aplicar la migración `2026-11-12_bff_login_source_quota.sql`.

Antes de actualizar una instalación existente, aplicar `2026-11-14_federated_logout_replay.sql` con el dueño del esquema. Si el rol de auth-server es distinto, concederle `SELECT, INSERT, DELETE` sobre `oidc_federated_logout_replay`. La tabla registra los identificadores de cierre federado ya procesados y la tarea de retención elimina las filas caducadas. Completar la actualización en todos los nodos para que compartan el control.

La migración `2026-11-15_attribute_levels.sql` añade el valor por defecto de los atributos (`oidc_attribute_def.default_value`) y la tabla `oidc_client_attribute`. `desplegar-auth.sh` la aplica sola; si el rol de auth-server es distinto del dueño del esquema, concederle `SELECT, INSERT, UPDATE, DELETE` sobre `oidc_client_attribute`.

La migración `2026-12-05_roles_gestionados_por_aplicacion.sql` (P2.27) añade `oidc_role.description` (opcional) y `oidc_app_webhook.role_events` (`false` por defecto); es aditiva, `desplegar-auth.sh` la aplica sola y `volver` sigue funcionando.

La migración `2026-11-16_fk_indexes.sql` solo crea índices (`CREATE INDEX IF NOT EXISTS`) para las claves ajenas que no tenían; no cambia datos y `desplegar-auth.sh` la aplica sola.

Las cuotas adicionales por cliente confidencial se cargan solo tras autenticar correctamente: 120/minuto en `/token` y `/revoke`, 600/minuto en `/introspect` y 30/minuto en `/device_authorization`. Los clientes públicos y los intentos fallidos no consumen ese bucket; se mantienen además los límites por IP.

Cada login comienza con una autorización OIDC validada. Todos sus pasos llevan `transaction_id`; los campos `client_id` del formulario no seleccionan la política. Cambiar la contraseña conserva la continuación, limpia la autenticación y exige credenciales nuevas. Cancelar MFA/consentimiento cierra solo la transacción correspondiente.

La introspección HTTP sirve a resource servers y solo activa access tokens. Los refresh tokens no se aceptan como bearer ni se activan a través de ese endpoint. El cierre de sesión web requiere confirmación y POST con CSRF; las sesiones OAuth se revocan mediante `/revoke`, revocación de consentimiento o la API de sesiones. Los clientes deben limpiar sus credenciales locales al cerrar sesión.

## Permisos y políticas

Un token de una aplicación no incorpora los roles GLOBAL del mismo usuario. La API administrativa exige su propia audiencia. Las modificaciones de la identidad compartida, contraseña y bloqueo global requieren superadministrador; los administradores de aplicación conservan la gestión permitida de su aplicación.

Las políticas de rutas adicionales del servidor se leen en cada petición y se ordenan desde las rutas más específicas. Una política sin authorities deniega el acceso. Los controles obligatorios de `/admin/superadmin/**`, `/admin/apps/**`, `/admin/clients/**`, `/admin/users/**` y autoservicio siguen siendo explícitos y no se rebajan con una política.

En resource servers, integrar el overload que recibe `EndpointPolicyClient` para observar modificaciones sin reiniciar. El overload que recibe una lista sigue representando una configuración estática. El TTL del modo dinámico acota el retraso de propagación; por defecto es cinco minutos. Una respuesta vacía elimina los permisos cacheados y un cache expirado nunca conserva un grant durante un fallo de red. La política de usar el último resultado válido solo opera mientras siga dentro del TTL.

## Infraestructura

- Usar un parche vigente de JDK 25 para compilar y ejecutar el servidor; la imagen de runtime usa Temurin 25. Consultar las [distribuciones mantenidas de Temurin](https://adoptium.net/temurin/releases?version=25).
- Servir únicamente HTTPS en producción y usar TLS con verificación de identidad para una base de datos externa. El perfil HTTP local solo se admite para loopback.
- Configurar límites compartidos por IP/cliente, tamaño máximo de cuerpo JSON, timeouts y capacidad en el proxy. El límite local de aplicación no sustituye la protección de varias instancias.
- Detrás de un proxy, definir `AUTH_TRUSTED_PROXIES` con una expresión regular Java que solo case con las IP de los proxies propios (por ejemplo `10\.0\.0\.5`). En el VPS, comprobar primero el peer inmediato tal como lo ve Tomcat, ya que el puerto en loopback del host puede aparecer como la IP del bridge dentro del contenedor. Guardar la expresión en `~/auth-server-datos/.env` y comprobar la IP efectiva del cliente y que una cabecera enviada directamente por un origen no confiable se ignora. Sin la variable no se confía en ningún proxy (SEC-01).
- La limitación compartida usa la IP de origen (una IPv6 cuenta por su prefijo /64, porque un cliente controla el /64 entero y rotaría direcciones; una IPv4 mapeada en IPv6 cuenta como IPv4; `ClientAddressKey`). Afecta solo a las claves de los límites, al cubo de contraseñas, al presupuesto del BFF y al autorregistro: la auditoría y los registros de inicio de sesión guardan la IP completa. `/login` y `/password/recovery/request` aplican además 10 solicitudes/minuto por cuenta y por IP. Los clientes confidenciales consumen su cuota propia solo después de autenticar; las tasas por endpoint y el presupuesto del BFF se describen en «Estado compartido».
- Mantener una sola instancia en staging hasta completar CLU-03. Su ensayo automatizado de dos nodos, proxy y PostgreSQL se valida en el job `browser-cluster` (parte del check `browser`); que exista esa topología de CI no constituye por sí solo aceptación para operar varias instancias en staging. La única caché local es la de secretos de cliente ya verificados (P2.20, ver «Capacidad por instancia»). No necesita prueba de caída: perderla solo obliga a repetir Argon2, y su clave incluye el hash guardado, así que una rotación la invalida en todas las instancias sin coordinarlas. Revisar este punto si se incorpora otra caché.
- `AUTH_CROSS_ORIGIN_OPENER_POLICY` (por defecto `same-origin`; también `same-origin-allow-popups` o `unsafe-none`): solo cambiarlo si un cliente abre el login en una ventana emergente y usa `window.opener` ([OIDC_CONFIGURATION.md](OIDC_CONFIGURATION.md#cabeceras-de-aislamiento-e-informes-de-csp)). Un valor distinto impide arrancar.
- Restringir permisos de la cuenta de base de datos, proteger backups y definir retención de auditoría, tokens y tarjetas antiguas.

### Capacidad por instancia (P2.20)

El [ensayo de carga del 25-11-2026](PRUEBAS_DE_CARGA.md#dimensionamiento-para-el-marketplace) identificó tres límites por instancia. Todos se ajustan con variables de entorno.

| Variable | Valor por defecto | Qué limita |
| --- | --- | --- |
| `AUTH_CLIENT_AUTH_VERIFIED_SECRET_CACHE_TTL` | `1h` (antes `5m`; `0` la apaga; máximo `1h`) | Cuánto tiempo recuerda la instancia que un secreto de cliente ya coincidió con su hash Argon2. Mientras dura, `/token`, `/introspect` y `/revoke` no repiten Argon2 para ese cliente. Rotar el secreto la invalida al momento (la clave incluye el hash guardado). |
| `AUTH_MACHINE_ADMIN_WRITES_PER_MINUTE` | `60` | Escrituras por minuto que admite la API de máquina de cada aplicación (bloqueos, altas, roles, atributos, grupos…); al pasarlo, `429` con `Retry-After`. Ver [ADMINISTRACION_POR_MAQUINAS.md](ADMINISTRACION_POR_MAQUINAS.md). |
| `AUTH_CLIENT_AUTH_VERIFIED_SECRET_CACHE_MAX_ENTRIES` | `1000` | Tamaño máximo de esa caché. Si se llena, primero se descartan las entradas caducadas y, si sigue llena, se vacía. |
| `AUTH_CLIENT_AUTH_MAX_CONCURRENT_SECRET_VERIFICATIONS` | `4` | Verificaciones Argon2 de secretos de cliente a la vez; el resto recibe `503` con reintento. |
| `AUTH_DB_POOL_MAX_SIZE` | `26` (antes `18`, `20` y `10`) | Conexiones del pool principal a PostgreSQL por instancia. Con el pool de escrituras independientes suman 30 como máximo; en reposo quedan 3. |
| `AUTH_DB_POOL_MIN_IDLE` | `2` (antes, igual al máximo) | Conexiones que el pool principal mantiene abiertas en reposo. Con carga crece hasta `AUTH_DB_POOL_MAX_SIZE` y vuelve a este mínimo cuando una conexión lleva `AUTH_DB_POOL_IDLE_TIMEOUT_MS` sin usarse. El pool de escrituras independientes mantiene 1. |
| `AUTH_DB_POOL_IDLE_TIMEOUT_MS` | `120000` (2 min) | Tiempo sin uso tras el que se cierra una conexión por encima del mínimo. |
| `AUTH_SHARED_STATE_INDEPENDENT_WRITES_POOL_SIZE` | `4` (antes `2`) | Pool propio (PERF-02) para los contadores de límites de abuso y las aserciones de cliente ya usadas, que se confirman aparte mientras la petición tiene su transacción abierta. Antes pedían una segunda conexión al pool principal y, con carga, todas las conexiones se quedaban esperándose entre sí. |
| `AUTH_SHARED_STATE_SESSION_LOCK_MAX_CONCURRENT` | `18` (antes `9` y `4`) | Peticiones de `/authorize`, login y consentimiento a la vez por instancia. Cada una retiene una conexión durante toda la petición. |
| `AUTH_SHARED_STATE_SESSION_LOCK_WAIT_TIMEOUT` | `20s` (antes `5s`; máximo `30s`) | Espera máxima por ese cerrojo antes de responder `503`. |

**Caché de secretos verificados:**
- Solo guarda verificaciones correctas: un secreto erróneo paga Argon2 siempre.
- Nunca guarda el secreto. Guarda un HMAC con una clave aleatoria que vive solo en la memoria del proceso, calculado sobre el cliente, el hash guardado y el secreto presentado.
- Rotar el secreto cambia el hash guardado, así que el secreto anterior deja de valer en el acto en todas las instancias.
- Las comprobaciones de método registrado, cliente confidencial y límites por cliente se siguen haciendo en cada petición.

**Regla para subir el cerrojo de sesión:** cada petición con cerrojo usa dos conexiones, la del cerrojo y la de sus consultas. Por eso conviene `cerrojos ≤ (pool − reservadas) / 2`:
- con un pool de 10, 4 cerrojos;
- con el pool por defecto (20), 9 cerrojos;
- con un pool de 30, hasta 14.

Antes de subir el pool, comprobar `max_connections` de PostgreSQL: el `infra-db` del VPS lo comparte con Gestión. La suma de los pools de todas las instancias y consumidores debe quedar por debajo. Si no cabe, poner PgBouncer delante.

**Desde el 28-11-2026, por decisión de Cons**, los valores por defecto son pool 20 y 9 cerrojos (antes, 10 y 4). Con 4 cerrojos por instancia, las esperas de 5 s y los timeouts de Hikari se repetían en el ensayo de carga.

En el VPS, `infra-db` pasa a `max_connections = 200` (Cons, 09-12-2026; se aplica al recrear postgres con `desplegar-db.sh`). Antes usaba el valor por defecto de PostgreSQL, 100. La configuración ajustada con carga (30 conexiones como máximo y 3 en reposo por instancia) está en [PRUEBAS_DE_CARGA.md](PRUEBAS_DE_CARGA.md#ajuste-en-el-pc-de-cons-09-12-2026). Una instancia de auth-server usa 20, y Gestión y el resto de consumidores usan sus propios pools: la suma debe quedar por debajo de 100, con margen para mantenimiento. Para varias instancias hay que hacer de nuevo la cuenta: con 3 instancias de 20 ya son 60.

Los valores por defecto salen del ajuste del 09-12-2026 (0 % de fallos reales hasta x40 con 2 CPU y 2 GB; ver PRUEBAS_DE_CARGA.md). Quien necesite el comportamiento anterior puede fijar `AUTH_DB_POOL_MAX_SIZE=18`, `AUTH_SHARED_STATE_INDEPENDENT_WRITES_POOL_SIZE=2`, `AUTH_SHARED_STATE_SESSION_LOCK_MAX_CONCURRENT=9`, `AUTH_SHARED_STATE_SESSION_LOCK_WAIT_TIMEOUT=5s` y `AUTH_CLIENT_AUTH_VERIFIED_SECRET_CACHE_TTL=5m`. Cada cambio se valida con el perfil `marketplace` de [PRUEBAS_DE_CARGA.md](PRUEBAS_DE_CARGA.md).

### Restauración de la base de autenticación

Un volcado de PostgreSQL puede retroceder el estado de revocación: en una prueba aislada se restauró una
instantánea previa a una revocación y la sesión volvió a estar activa. No publiques un `auth-server` restaurado
antes de aplicar el guard de recuperación:

1. Detén auth-server y restaura `auth`, los roles globales y la configuración/CA que corresponden a ese backup.
2. Antes de arrancar auth-server, ejecuta como operador de base de datos:
   ```bash
   psql -v ON_ERROR_STOP=1 -d auth -f scripts/restore-invalidate-authentication.sql
   ```
3. El script transaccional revoca todas las sesiones OP, concesiones, familias y tokens; consume códigos de
   autorización, retos y códigos de recuperación pendientes; cancela notificaciones no consumidas e incrementa
   `security_epoch` para cada identidad. Verifica que no queda ningún artefacto activo y revierte toda la
   operación si una aserción falla. Todas las personas deberán autenticarse de nuevo.
4. Arranca auth-server y verifica readiness, TLS de PostgreSQL, JWKS, outbox y el flujo de autorización antes
   de volver a abrir tráfico.

El guard evita que la base restaurada acepte sesiones OP o refresh tokens que aparecían activos en una copia
antigua. Un resource server que acepta JWT sin introspección puede seguir aceptando un access token ya emitido
hasta su expiración (el valor predeterminado máximo es 300 s, más el margen de reloj del consumidor); mantener
las APIs protegidas en mantenimiento durante esa ventana o usar introspección online. El guard no envía por sí
mismo Back-Channel Logout a las sesiones locales que mantengan los RP.

Para el staging OPS-05, el propietario aprobó RTO ≤30 min y RPO ≤24 h. La copia cifrada de Google Drive con Restic se programa diariamente a las 03:15 Europe/Madrid; el cron la invoca cada hora y el script sale sin copiar el resto del día. El 22-10-2026 se ejecutó restic check --read-data sin errores y se restauró el snapshot 20261021T234634Z en un directorio aislado. Restore y verificación tardaron 22 s; checksums correctos, 17 bases SQLite, 39 tablas en auth y 8 en consgest. Es evidencia de staging de tamaño pequeño, no un RTO demostrado para producción. El RPO depende de que el job diario termine; supervisar su marcador de éxito y errores.

La contraseña de Restic no se guarda en Git. El job la recibe mediante RESTIC_PASSWORD_FILE, que apunta al archivo protegido de runtime (modo 0600) necesario para la ejecución desatendida. Mantener además la copia independiente de la clave fuera del VPS. No borrar el archivo del servidor mientras el job siga usándolo.

En la restauración aislada se restauraron base y configuración/TLS, se ejecutó el guard anterior y auth-server llegó a readiness con TLS. El guard evita reactivar sesiones OP, grants, tokens y códigos presentes en una instantánea antigua. Los resource servers que validan JWT localmente aún pueden aceptar un access token emitido hasta su exp (máximo configurado 300 s, más el margen de reloj); mantener las APIs sensibles en mantenimiento durante esa ventana o exigir introspección online. El guard no cierra sesiones locales que mantengan los RP ni envía por sí solo Back-Channel Logout. El informe de [OPS-05](history/PLAN_ACCION_AVANCE_OPS05_2026-10-22.md) conserva el alcance de la prueba y sus límites.

### SMTP de correo

El correo requiere STARTTLS, verificación de identidad del servidor y timeouts. La configuración utiliza
`sendmail.smtp`, con `mail.smtp.starttls.required=true` y `mail.smtp.ssl.checkserveridentity=true`.

Para OPS-05 se usa Gmail, no SES. El entorno de staging quedó configurado con smtp.gmail.com:587, autenticación y STARTTLS con identidad verificada; SMTP_FROM y SMTP_USERNAME coinciden con la cuenta autorizada. Una petición de verificación por la ruta de auth-server produjo un evento IDENTITY_MAIL en estado DELIVERED. El proveedor SMTP aceptó el mensaje; ese estado no garantiza su colocación en la bandeja. La configuración de auth-server requiere un remitente explícito y no usa fallback. Guardar la contraseña de aplicación solo en el gestor de secretos o archivo de runtime protegido, nunca en Git.

### Tiempos y reintentos por sistema externo (ASVS 13.1.2, 13.1.3)

Tabla única. Ningún cliente HTTP saliente sigue redirecciones ni reintenta por su cuenta: lo que se repite, lo repite la outbox (5 intentos, espera 30 s × 2^(n−1) con tope de 1 h; `identity.outbox.max-attempts` y `retry-seconds`). Agotados, el evento queda `DEAD` y lo ve la comprobación `outbox` de la salud de preparación y sus alertas.

| Sistema | Conexión / TLS | Lectura | Reintentos | Si falla |
|---|---|---|---|---|
| PostgreSQL | pool `AUTH_DB_POOL_MAX_SIZE` (26 + 4); cerrojo de sesión: espera 20 s (máx. 30 s), consulta 2 s | — | No (la petición termina) | `503` con `Retry-After: 1`; nunca pasa a memoria local |
| SMTP (correo) | 5 s | lectura y escritura 10 s | Outbox | El correo se reintenta; códigos de un solo uso caducan con su notificación |
| Cierre de sesión por canal trasero y eventos de usuario (webhooks) | 3 s / TLS 3 s | 5 s | Outbox | Evento `DEAD` tras 5 intentos; la sesión local ya está cerrada |
| Proveedor OIDC externo (federación: descubrimiento, JWKS, token) | 4 s / TLS 4 s; espera de pool 1 s | 6 s | No | El inicio con ese proveedor falla con mensaje; la persona puede reintentar o usar otro método |
| Documentos remotos de clientes (`sector_identifier_uri`, metadatos de `client_id` por URL) | 3 s / TLS 3 s | 4 s | No | El registro o la solicitud se rechaza con 400 |
| Comprobación de contraseñas filtradas (HIBP) | `identity.password.breach-check.timeout-ms` (2 s) | igual | No | Se admite la contraseña y se registra un aviso (fallo abierto: no bloquea el cambio) |
| Colector externo de auditoría (P2.4, opcional) | `audit.forward.timeout` (10 s) | igual | Siguiente ciclo, entrega al menos una vez | El cursor no avanza; el colector deduplica por `id` |
| Back-end del BFF hacia la API | 5 s | 15 s (60 s tarjeta de coordenadas) | No | Error al navegador; la sesión BFF se conserva |

## Supervisión (OPS-02)

Actuator escucha en `AUTH_MANAGEMENT_PORT` (8081 por defecto). Ese puerto no se publica en el proxy: solo
lo alcanzan el orquestador y Prometheus desde la red interna. Expone únicamente:

- `/actuator/health/liveness`: el proceso responde. No consulta dependencias.
- `/actuator/health/readiness`: base de datos, una clave de firma activa y publicada, y el outbox legible. El
  `HEALTHCHECK` de la imagen usa este endpoint. Un atasco del outbox (por ejemplo, SMTP caído) no saca la
  instancia del balanceador; se vigila con métricas.
- `/actuator/prometheus`: métricas JVM, HTTP y de base de datos, más `auth_outbox_events{status}` y
  `auth_outbox_oldest_pending_age_seconds`. Ninguna serie lleva usuario, cliente ni token como etiqueta.

Las respuestas de health no muestran detalles. El resto de endpoints de Actuator están desactivados.

Métricas de seguridad (contadores, con etiquetas de un conjunto fijo):

- `auth_login_factor_total{factor,outcome}`: comprobaciones de contraseña y de segundo factor;
  `outcome` es `success`, `failure` o `locked` (el intento que bloquea la cuenta).
- `auth_tokens_issued_total{grant_type}`: tokens emitidos por `authorization_code` y `refresh_token`.
- `auth_refresh_reuse_total`: reutilizaciones de refresh token; cada una revoca su familia.
- `auth_rate_limited_total{endpoint}`: peticiones rechazadas con 429 por el limitador.
- `auth_csp_violations_total{directive}`: bloqueos de CSP que informan los navegadores en `/csp-report`.
  Un pico tras desplegar suele ser un recurso nuevo que la CSP no permite; uno sin despliegue puede ser
  un intento de inyección. El log `csp_violation` (máx. 30 líneas por minuto) da la directiva y el origen.
- `auth_outbox_handler_failures_total`: fallos de entrega del outbox. El log registra el id del evento,
  su tipo y la clase de la excepción, nunca el mensaje ni el contenido.

Las reglas de alerta para Prometheus están en [deploy/monitoring/alerts.yml](../deploy/monitoring/alerts.yml):
servidor no listo, reutilización de refresh token, picos de fallos de contraseña o MFA, bloqueos de
cuentas, limitador activo, outbox atascado, eventos muertos y fallos repetidos de entrega. Un test
simula esos eventos y comprueba que cada métrica que usan las reglas existe y no lleva identidades.

### Auditoría y correlación

Cada petición recibe un id (`X-Request-Id`): se acepta el del proxy si es un token corto de
`[A-Za-z0-9._-]` y, si no, se genera uno. Aparece en cada línea del log (`[id]`), en la respuesta y en
`audit_log.request_id`, así que una acción auditada se enlaza con su log sin guardar credenciales.

En PostgreSQL `audit_log` es solo de inserción: un trigger rechaza cualquier `UPDATE` y los `DELETE`,
salvo dentro de una transacción que haga antes `SET LOCAL auth.audit_purge = 'on'` (reservado a la
retención de OPS-04). `GET /admin/superadmin/audit?from=&to=&limit=` exporta en JSON, del más reciente
al más antiguo, una ventana `[from, to)` de hasta 1000 filas; solo superadmin, y cada exportación queda
a su vez auditada (`AUDIT_EXPORT`).

## Retención y limpieza (OPS-04)

`RetentionService` borra datos caducados cada 15 minutos (`retention.interval`, primer pase a los 10
minutos) en lotes pequeños (`retention.batch-size`, 500; `retention.max-batches-per-run`, 20), cada
lote en su propia transacción. Si un pase se corta, el siguiente continúa; repetirlo no hace nada.

| Datos | Se borran |
| --- | --- |
| Códigos de autorización sin familia, retos passkey, avisos por correo, códigos de recuperación | 1 día después de caducar |
| Familias de refresh con sus tokens y códigos | `retention.grace` (7 días) después de su caducidad absoluta, bajo el mismo bloqueo usuario→familia que un refresh |
| Grants, vínculos cliente y sesiones OP | Tras `retention.grace`, y solo cuando nada los referencia |
| Outbox entregado / muerto | 7 días / 30 días tras terminar (`retention.outbox-delivered`, `retention.outbox-dead`); los pendientes nunca |
| Eventos de login | 180 días (`retention.login-events`) |
| Auditoría | 365 días (`retention.audit-log`, mínimo 30); en PostgreSQL el borrado activa `auth.audit_purge` solo en esa transacción |
| Apartado de cuentas borradas (AR-8) | Al vencer el plazo de cada aplicación (política de borrado) o el global (`IDENTITY_ERASURE_TRAIL_RETENTION`, `P365D`); la copia global solo con `IDENTITY_ERASURE_TRAIL_ENABLED=true` (apagada). Retenciones liberadas y peticiones resueltas, con el plazo de la auditoría |

Lo cubierto por una **retención por incidente** activa (AR-8: eventos de login, IP/navegador/`sid` de los inicios, auditoría sobre la persona y su parte del apartado) no se borra hasta liberarla. `IDENTITY_ERASURE_TRAIL_MAX_ROWS` (5000) limita los accesos copiados al borrar una cuenta. Ver [PRIVACIDAD.md](PRIVACIDAD.md#borrado-con-rastro-conservado-ar-8).

Mientras una familia está dentro del periodo de gracia, un refresh repetido la sigue encontrando y se
rechaza como reutilización. Métricas: `auth_retention_deleted_total{table}` y
`auth_retention_last_success` (alerta `AuthRetentionStale`). `retention.enabled=false` lo desactiva.

## Comprobaciones de staging

La pila de referencia (proxy HTTPS, imágenes construidas desde el tag, PostgreSQL y validación de la
configuración antes de arrancar) está en [deploy/staging](../deploy/staging/README.md).

En el staging del propietario se verificaron el flujo público OIDC/BFF, SMTP con
STARTTLS y certificado verificado, 80 ciclos login/intercambio/revocación a 8 por
minuto, PostgreSQL con `verify-full`, readiness ante caída de la base y restauración
de una copia Restic de Google Drive. Los objetivos acordados son RTO ≤30 minutos y
RPO ≤24 horas. Son mediciones de una base pequeña de staging; no prueban alta
disponibilidad ni garantizan el mismo RTO en producción. Los resultados y límites
están en [el informe OPS-05](history/PLAN_ACCION_AVANCE_OPS05_2026-10-22.md).

El portal vive en el proyecto Angular independiente `portal-admin` y usa el BFF
confidencial `portal-admin-bff`: Code + PKCE S256, sesión `HttpOnly` y audiencia
`GLOBAL_ADMIN`. El navegador no recibe tokens OAuth. El bundle
`dist/portal-admin/browser/` se monta con `PORTAL_ADMIN_STATIC_LOCATION`, una URI
de directorio terminada en `/`; las URIs exactas y el contrato de autenticación
están en el README del portal.

Configurar los orígenes exactos de los clientes web de confianza en
`oidc.allowed-origins`: se utilizan para CORS y para las redirecciones de
formularios en CSP, sin comodines. Chromium puede aplicar `form-action` a toda
la cadena de redirecciones del consentimiento. `Referrer-Policy: strict-origin`
conserva el Origin del formulario y oculta rutas y parámetros.

La extracción incluye pruebas Chromium del bundle de producción y del servidor
de desarrollo Angular con proxy. Usan H2 efímera y correo simulado, y comprueban
login, renovación, logout, permisos, administración y generación de tarjeta MFA.
Estas pruebas no acceden a la base real ni envían correos. Una eliminación de
cliente retira sus credenciales, consentimientos y vínculos en una transacción;
se conserva el registro de auditoría independiente.

Validar login, MFA por correo y tarjeta, consentimiento, scopes, expiración, cambio de contraseña y logout desde los consumidores reales. Confirmar que el portal externo carga con CSP, que el issuer coincide con discovery y que las cookies son Secure/HttpOnly. Verificar que un token de otra audiencia y cualquier refresh token reciben rechazo en recursos protegidos.

Comprobar la propagación de cambios de roles y políticas, el comportamiento ante un reinicio o fallo de red y la rotación de claves. Medir carga sobre Argon2, base de datos, límites de IP y el proxy. Los tests de fuente y el PostgreSQL aislado no sustituyen estas comprobaciones del despliegue.

## Evidencias y CI

Conservar como evidencia de cada candidato los XML de Surefire, `target/spotbugsXml.xml`,
el SBOM de `target/sbom` y los informes de dependencias/secretos producidos por el
workflow. La matriz estática vigente se regenera con
`python scripts/export_static_findings.py target/spotbugsXml.xml`; las decisiones
desconocidas quedan abiertas. Repetir el análisis de dependencias en cada entrega,
porque la base de avisos cambia. La CI no despliega automáticamente a producción.

### Accesos cortos de auth.construk.es

Cloudflare gestiona dos Single Redirects en la fase `http_request_dynamic_redirect` para peticiones GET y HEAD al host exacto `auth.construk.es`. Ambas usan HTTP 302 y conservan la cadena de consulta:

- `/` redirige a `https://auth.construk.es/auth-server/`.
- `/portal` redirige a `https://auth.construk.es/auth-server/portal-admin/app`.

Las rutas de destino, el issuer OIDC y las URLs registradas del cliente BFF mantienen su configuración. Los accesos cortos no requieren modificar el esquema ni los registros de clientes. Para comprobarlos tras un cambio de Cloudflare, consultar con `curl -I https://auth.construk.es/` y `curl -I https://auth.construk.es/portal` y verificar los encabezados `Location`; después comprobar el acceso y el inicio de sesión del portal. Las reglas de Cloudflare son configuración externa al despliegue Docker y deben conservarse al gestionar la zona.
