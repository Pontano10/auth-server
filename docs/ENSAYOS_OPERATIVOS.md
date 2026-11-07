# Ensayos operativos (OPS-01, OPS-02, CONS-01)

Guion para generar la evidencia que pide la [hoja de ruta](HOJA_DE_RUTA.md). Los ensayos se lanzan desde la VPS de pruebas y deben conservar el informe resultante; ninguno toca los datos de producción.

## OPS-01 — Recuperación cronometrada (RTO 30 min, RPO 24 h)

1. Anota la hora de «declaración de indisponibilidad».
2. En la VPS: `deploy/vps/ensayar-recuperacion.sh informe.txt`. Comprueba la edad de la última copia (RPO), arranca un PostgreSQL desechable, restaura `auth` y `consgest` y comprueba tablas, filas y clave de firma activa; imprime el tiempo de cada fase.
3. Fase de aplicación (manual): levanta auth-server contra la restauración con los secretos de la copia externa (Restic) y anota la hora en que `/actuator/health` devuelve `UP` y un login de prueba funciona.
4. Resultado = hora de `UP` − hora de declaración. Guarda el informe y las desviaciones aquí o en `history/`.

Cierre: RTO ≤ 30 min y copia ≤ 24 h, o Cons registra objetivos revisados.

## OPS-02 — Actualización, migración y rollback

1. Copia previa: `deploy/vps/respaldar.sh db`.
2. Despliega la versión nueva con `desplegar-auth.sh` en el entorno de pruebas, con sesiones activas y una sesión revocada de antemano.
3. Comprueba: migraciones aplicadas, health, las sesiones válidas siguen siendo válidas y la revocada **no** reaparece.
4. Ejecuta `volver` y repite las comprobaciones. Anota qué migraciones no admiten rollback directo (las que solo añaden columnas nulas, como `2026-11-05_app_password_rules.sql`, son compatibles hacia atrás).

## CONS-01 — Validación real con ConsGest

Casos a registrar (versión, configuración sin secretos, resultado): login con y sin MFA, llamada MCP desde el DM permitido de Telegram tras la corrección de audiencia, renovación con refresh, logout y back-channel, caducidad, revocación y rechazo de token revocado. El repositorio de ConsGest queda fuera del alcance de este proyecto: las comprobaciones de ese lado (y CONS-02, despliegue y credenciales) las verifica Cons o su proyecto de Gestión.

## Resultados de los ensayos (6 y 7 de noviembre de 2026)

Entorno: VPS de pruebas (`infraestructura-ia`), código de `f477293` (#156) en producción de pruebas. Datos ficticios. Se lanzaron desde la sesión remota del proyecto con la autorización de Cons en el hilo.

### OPS-01 — Recuperación cronometrada (cumple)

| Fase | Resultado |
| --- | --- |
| Antigüedad de la copia (RPO, objetivo ≤ 24 h) | 0 h tras la copia previa; la nocturna tenía 10 h. |
| Arranque de PostgreSQL desechable | 3 s |
| Restauración de `auth` (64 tablas) | 1 s |
| Restauración de `consgest` (195 tablas) | 5 s |
| Comprobaciones (usuarios, clientes, apps, clave de firma activa) | correctas |
| Total medido sin la aplicación | 12 s |
| auth-server aislado sobre la restauración (compose `ensayo-ops01`, puerto 18093) hasta `/actuator/health` = `UP` | 29 s desde el inicio del ensayo |
| `/.well-known/openid-configuration` | 200 |

Es una cota inferior del RTO: la imagen y el portal ya estaban en disco y no se incluyó la exposición por Cloudflare ni TLS `verify-full`. Con 29 s frente a 30 min queda mucho margen. La copia externa en Drive tiene 19 snapshots diarios (15 de octubre a 6 de noviembre) y el último correcto es del mismo día.

Desviaciones:

- `~/auth-server-datos/.env` no se puede cargar con `source` en el shell (un valor con espacios sin comillas). Usar `--env-file` de Compose para automatizar el ensayo.
- Dentro de `infra-db`, `psql` exige `docker exec -u postgres` (autenticación peer).
- Restauración desde Drive (7 de noviembre): `scripts/offsite-backup.py restore --snapshot latest` del servidor de copias, en un directorio nuevo, recuperó el último snapshot (62 MB) en 15 s con las sumas de comprobación verificadas; el volcado de `auth` que contiene se lee con `pg_restore --list` (516 entradas). El directorio restaurado se borró después porque contiene secretos. Falta cronometrar una recuperación completa partiendo solo de Drive en un servidor vacío.

### OPS-02 — Actualización, migración y rollback (cumple)

Se bajó de `f477293` a `895a249` (#155) y se volvió a `main`:

| Paso | Duración | Corte observado |
| --- | --- | --- |
| Despliegue de #155 (`--sin-traer --sin-copia`, con compilación) | 1 min 42 s | ≈ 25 s (502 público mientras arranca Spring) |
| Vuelta a `main` con `desplegar-auth.sh` (con copia) | 52 s | ≈ 19 s |

- Sesiones: recuentos idénticos antes y después (27 sesiones OP, 5 activas, 22 revocadas; 37 familias de token, 2 activas; 2 refresh vigentes y 40 revocados). Las revocadas no reaparecen y las válidas siguen. No había credenciales de prueba para abrir una sesión nueva, así que la comprobación fue por recuentos y huellas de identificadores.
- Salud: `/actuator/health` = `UP` y sin ERROR/WARN en ambos sentidos.
- Migraciones: la diferencia de esquema #155 → #156 solo añade columnas (`global_pwd_attempts`, `global_mfa_attempts` con valor por defecto, y `global_lock_pwd_until`, `global_lock_mfa_until` nulables). El código antiguo arranca con las columnas nuevas presentes porque Hibernate `validate` ignora las sobrantes, por lo que **bajar de versión es compatible**. Lo incompatible es el orden inverso: código nuevo antes que el esquema (`missing column [global_lock_mfa_until]`, visto el 6 de noviembre a las 11:33). El esquema debe aplicarse antes de recrear el contenedor; desde #157 `desplegar-auth.sh` lo hace.
- `desplegar-auth.sh volver` solo recupera la imagen anterior; si es la misma que la actual (como aquí), no retrocede. Para volver a una versión concreta: `git checkout <commit>` y `desplegar-auth.sh --sin-traer`.

### Grupos (#152/#154) en un clon aislado (cumple)

La prueba se hizo con un PostgreSQL desechable restaurado de un volcado y una instancia de la misma imagen (puerto 18094), sin escribir en la base viva. Flujo real: authorize, login, consentimiento, token y `/userinfo`.

- Miembro con scope `attributes`: claim `urn:construk:auth:groups:v1` con el grupo y su atributo, y rol heredado del grupo en `roles`.
- Usuario fuera del grupo: sin claim ni roles.
- Miembro sin scope `attributes`: sin claim, con el rol heredado.
- Quitarlo del grupo o desactivar el grupo: desaparecen claim y rol; al volver a añadirlo reaparecen.
- No probados: `/introspect` (necesita el secreto de un cliente recurso) y el scope `group:<slug>` (#160) por no estar desplegado. ConsGest no pide hoy el scope `attributes`, así que no ejercita el claim.
