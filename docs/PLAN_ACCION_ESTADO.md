# Estado vivo del plan de acción de identidad

Punto de reanudación único del [plan](PLAN_ACCION_IDENTIDAD_2026-10-15.md). Se actualiza en cada
incremento; el detalle de cada tarea sigue en su informe `docs/history/PLAN_ACCION_AVANCE_*` y el estado
máquina en el [backlog JSON](plan/identity-action-backlog-2026-10-15.json) (`execution`).

## Situación (21 de octubre de 2026)

- **38 completadas, 4 en curso, 13 pendientes** (55 tareas).
- Completadas hoy: **BAS-07** y **BAS-06** ([avance](history/PLAN_ACCION_AVANCE_BAS06_BAS07_2026-10-19.md)) y **MFA-04**
  ([avance](history/PLAN_ACCION_AVANCE_MFA04_2026-10-19.md); falta registrar la matriz con
  dispositivos físicos) y **BFF-01** ([avance](history/PLAN_ACCION_AVANCE_BFF01_2026-10-19.md),
  [ADR 0018](adr/0018-bff-portal-sesion-rp.md)) y **BFF-02**
  ([avance](history/PLAN_ACCION_AVANCE_BFF02_2026-10-19.md): módulo BFF en auth-server, PR #19 a #23) y **BFF-03**
  ([avance](history/PLAN_ACCION_AVANCE_BFF03_2026-10-19.md): portal-admin #14 usa el BFF; sin tokens en el navegador) y **BFF-04**
  ([avance](history/PLAN_ACCION_AVANCE_BFF04_2026-10-19.md): nombre real, carreras de refresh/logout, cliente SPA retirado) y **SDK-01**
  ([avance](history/PLAN_ACCION_AVANCE_SDK01_2026-10-19.md): modos bearer y contratos en auth-rs-lib #6) y **SDK-02**
  ([avance](history/PLAN_ACCION_AVANCE_SDK02_2026-10-19.md): validación bearer en auth-rs-lib #7) y **SDK-03**
  ([avance](history/PLAN_ACCION_AVANCE_SDK03_2026-10-19.md): authorities y cachés en auth-rs-lib #8) y **SDK-04**
  ([avance](history/PLAN_ACCION_AVANCE_SDK04_2026-10-19.md): auth-rs-lib 0.2.0 publicada; la API de ejemplo de auth-e2e usa solo la biblioteca) y **OID-04**
  ([avance](history/PLAN_ACCION_AVANCE_OID04_2026-10-19.md): suite oficial OpenID e interoperabilidad en verde en CI sobre el código actual; sin certificación) y **BAS-03**
  ([avance](history/PLAN_ACCION_AVANCE_BAS03_2026-10-20.md): secretos, OSV y SBOM en el CI; pipeline coordinado de los tres proyectos) y **OPS-01**
  ([avance](history/PLAN_ACCION_AVANCE_OPS01_2026-10-20.md): pila de staging de referencia y validación de configuración; sin desplegar) y **OPS-02**
  ([avance](history/PLAN_ACCION_AVANCE_OPS02_2026-10-20.md): salud y métricas en un puerto interno, reglas de alerta, auditoría solo de inserción con exportación y correlación) y **OPS-03**
  ([avance](history/PLAN_ACCION_AVANCE_OPS03_2026-10-20.md): clave de cifrado versionada con recifrado, secretos desde ficheros y retirada segura de claves de firma) y **OPS-04**
  ([avance](history/PLAN_ACCION_AVANCE_OPS04_2026-10-20.md): limpieza periódica por lotes de datos caducados, con periodo de gracia para detectar reutilización de refresh).
- En curso:
  - **OPS-05**: probado en el entorno real de staging ([avance](history/PLAN_ACCION_AVANCE_OPS05_2026-10-21.md)):
    Gmail aceptó un mensaje, DB TLS y límites están activos, se midió Argon2, se restauró una copia y se probó
    una caída DB. La salvaguarda evita revivir sesiones tras una restauración antigua. Siguen pendientes la
    confirmación del correo, carga válida bajo los límites finales (la credencial de cliente disponible no tiene
    permiso de aprovisionamiento; HTTP 403),
    objetivos/periodicidad RTO-RPO y cierre operativo.
  - **BAS-05**: falta que el propietario marque los checks obligatorios en `main`.
  - **GOV-01**: hecho lo del repositorio; faltan los ajustes de la forja (abajo).
  - **REL-01**: proceso de releases listo ([avance](history/PLAN_ACCION_AVANCE_REL01_2026-10-19.md),
    [procedimiento](RELEASES.md)); el propietario aplaza la primera versión hasta que el proyecto esté más pulido
    (19-10-2026); `main` vuelve a `0.1.0-SNAPSHOT` y el borrador `v0.1.0` antiguo puede borrarse.
- La migración a PostgreSQL (antes PR #9) se fusionó como #13; el check de base de datos es `postgresql`.

## Pendiente del propietario (forja)

En los cuatro repositorios:
1. Proteger `main` con checks obligatorios: en auth-server `Verify / verify`, el check de base de
   datos `postgresql` y `Image / e2e / e2e`.
2. Activar *Automatically delete head branches* y borrar las ramas ya fusionadas.
3. En auth-e2e y auth-rs-lib, *Allow GitHub Actions to create and approve pull requests*.
4. Activar *Private vulnerability reporting* (lo usa `SECURITY.md`).

## Cómo reanudar desde otra cuenta (21-10-2026)

Estado exacto: 38 tareas completadas, 4 en curso (BAS-05, GOV-01, REL-01 y **OPS-05**), 13 pendientes. El PR
[auth-server #38](https://github.com/construk/auth-server/pull/38) se fusionó como
`5a9bdd3159f977164fc08b6df0a67c1359eae31e` y su rama se eliminó. Esta continuación está en una rama nueva
`codex/ops-05-recovery-validation`; se abrirá una PR propia cuando el incremento esté revisado. Cada tarea usa
una rama desde `origin/main` actualizado y una PR; no se reutilizan ni se reescriben ramas de tareas anteriores.

**Cómo se trabaja** (lo acordado con el propietario, Cons; escribe en español y quiere resúmenes sencillos):
una rama nueva y una PR por tarea, en orden del plan; Claude fusiona sus PR en verde pero **nunca publica
releases**. Al cerrar cada tarea se actualizan este fichero, el backlog JSON
(`docs/plan/identity-action-backlog-2026-10-15.json`, con `json.dumps(indent=2, ensure_ascii=False)`), el
apartado 1 del plan y un informe `docs/history/PLAN_ACCION_AVANCE_*`.
Compilar en local: `./mvnw -q -Djava.version=21 clean verify` (JDK 21; umbral de cobertura 90 % en líneas y
ramas). Docker local no está disponible; PostgreSQL/Compose y la caída controlada se probaron en el VPS, y las
suites de e2e siguen cubiertas por CI. Los cambios GitHub de GOV-01 siguen siendo tarea del propietario.

**Entorno de pruebas real (OPS-05).** Es el despliegue de *consbonela-gestion* en el VPS del propietario (alias SSH
`infraestructura-ia`, Ubuntu 22.04, accesible desde su PC `CONS-PC` mediante una sesión de Remote Control; el
dominio `construk.es` apunta a otra máquina, no a este VPS). Está en `~/consbonela-gestion/despliegue` (compose,
`actualizar.sh`, `copia.sh`, `portal.sh`, `alta-inicial.mjs`): `auth.construk.es` → auth-server en `127.0.0.1:18083`
y `gestion.construk.es` → la aplicación en `127.0.0.1:18082`, ambos por un túnel de Cloudflare (rutas en
Cloudflare → Networking → Tunnels → infraestructura-ia; TLS público termina en Cloudflare). auth-server usa la
imagen local `auth-server:local`; el portal lo sirve el propio auth-server. El propietario eligió Gmail SMTP,
no SES. Compose ahora exige TLS PostgreSQL con `verify-full`, CA de solo lectura y límites de recursos; el
healthcheck usa readiness DB-aware. Las copias se hacen con `copia.sh` (`despliegue/copias`).
Cambios del VPS pendientes de sincronizar por el propietario en `consgest`: `despliegue/auth-server-local.yml`
(`oidc.backchannel.destinations` para `https://gestion.construk.es`, 8 IPs de Cloudflare) y `compose.yaml`
(TLS/CA, límites, healthcheck y snapshots). Si Cloudflare cambia sus IPs, los avisos de logout pueden fallar con
`DESTINATION_BLOCKED` (alerta: `auth_outbox_events{status="dead"} > 0`). `despliegue/alta/credenciales.txt`
permanece como tarea del propietario para retirar después de guardar los secretos. El entorno es de pruebas;
las copias locales llevan permisos restringidos y no se muestran valores secretos.

**Resultados medidos**: 3.001 discovery/JWKS a 50 rps durante 60 s, cero errores, p95 40 ms/p99 63 ms; reinicio
anterior ~16 s; restore pequeño 0,52 s. Carga válida anterior a los topes finales: 80 logins completos con
tokens/revocaciones y RP logout. Bajo los topes actuales: 80 rechazos dummy Argon2, cuatro simultáneos, p50
724 ms/p95 1,37 s/p99 1,95 s, pico observado 1.316 MiB de 2 GiB y cero 429/errores. DB TLS: 20/20 conexiones
TCP con SSL y HBA rechaza texto claro. En el outbox hay 84 BCL entregados y 3 eventos históricos DEAD.

**Qué falta para cerrar OPS-05**: confirmar recepción del correo Gmail y probar outbox de la aplicación; repetir
login válido/token/revocación bajo límites finales (el archivo de alta solo contiene credenciales de cliente, no
la contraseña del usuario); iniciar una instancia aislada con la DB/keys/config restauradas; y fijar RTO/RPO y
verificar la periodicidad/copia externa. La prueba de una copia antigua confirmó que puede revivir una sesión;
el guard `scripts/restore-invalidate-authentication.sql` se probó en una restauración aislada y obliga a todos a
autenticarse de nuevo. El reinicio y restore medidos no fijan objetivos para datos de mayor tamaño. Al cerrar,
seguir con OPS-06 por dependencias.

**Otros pendientes del propietario**: ajustes de GitHub de GOV-01 (apartado anterior), subir al repositorio de
consgest los cambios de `despliegue/` y borrar `credenciales.txt`; REL-01 (0.1.0) solo cuando él lo pida. El
portal tiene un fallo intermitente conocido en el e2e de login (pasa al reintentar; `auth-e2e` ya imprime
diagnósticos).

## Siguiente paso

1. Cerrar OPS-05 cuando el propietario confirme el objetivo RTO/RPO y la recepción; terminar los tres ensayos
   pendientes del apartado anterior y actualizar informe, backlog y plan.
2. **REL-01**: publicar 0.1.0 cuando el propietario lo pida (pasos en [RELEASES.md](RELEASES.md)).
