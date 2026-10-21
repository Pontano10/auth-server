# Estado vivo del plan de acción de identidad

Punto de reanudación único del [plan](PLAN_ACCION_IDENTIDAD_2026-10-15.md). Se actualiza en cada
incremento; el detalle de cada tarea sigue en su informe `docs/history/PLAN_ACCION_AVANCE_*` y el estado
máquina en el [backlog JSON](plan/identity-action-backlog-2026-10-15.json) (`execution`).

## Situación (20 de octubre de 2026)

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
  - **OPS-05**: probado en el entorno de pruebas real ([avance](history/PLAN_ACCION_AVANCE_OPS05_2026-10-21.md)):
    restauración, reinicio y carga ligera. Faltan carga de login/Argon2, restauración sin resucitar sesiones
    revocadas, SMTP real con Gmail (no SES), TLS de base de datos, límites de recursos y fallos de red.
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
abierto es [auth-server #38](https://github.com/construk/auth-server/pull/38) (receta de staging para túnel y
registro de OPS-05), en la rama `claude/plan-accion-5v4qv0`; se fusiona cuando todos sus checks estén en verde.
Cada tarea nueva tendrá una rama propia, creada desde `origin/main` actualizado, y una PR. Tras fusionarla se
borra esa rama; no se reutilizan ni se reescriben ramas de tareas anteriores.

**Cómo se trabaja** (lo acordado con el propietario, Cons; escribe en español y quiere resúmenes sencillos):
una rama nueva y una PR por tarea, en orden del plan; Claude fusiona sus PR en verde pero **nunca publica
releases**. Al cerrar cada tarea se actualizan este fichero, el backlog JSON
(`docs/plan/identity-action-backlog-2026-10-15.json`, con `json.dumps(indent=2, ensure_ascii=False)`), el
apartado 1 del plan y un informe `docs/history/PLAN_ACCION_AVANCE_*`.
Compilar en local: `./mvnw -q -Djava.version=21 verify` (solo hay JDK 21; umbral de cobertura 90 % en líneas y
ramas, y está justo en el límite: cada rama nueva necesita test). No se puede ejecutar Docker en esa sesión; e2e y
PostgreSQL se validan en el CI. Los accesos a GitHub no permiten borrar ramas ni cambiar protecciones.

**Entorno de pruebas real (OPS-05).** Es el despliegue de *consbonela-gestion* en el VPS del propietario (alias SSH
`infraestructura-ia`, Ubuntu 22.04, accesible desde su PC `CONS-PC` mediante una sesión de Remote Control; el
dominio `construk.es` apunta a otra máquina, no a este VPS). Está en `~/consbonela-gestion/despliegue` (compose,
`actualizar.sh`, `copia.sh`, `portal.sh`, `alta-inicial.mjs`): `auth.construk.es` → auth-server en `127.0.0.1:18083`
y `gestion.construk.es` → la aplicación en `127.0.0.1:18082`, ambos por un túnel de Cloudflare (rutas en
Cloudflare → Networking → Tunnels → infraestructura-ia; TLS lo pone Cloudflare). auth-server corre desde `main`
(`74b3089`) con la imagen `auth-server:local` (la anterior queda como `auth-server:anterior`); el portal lo sirve
el propio auth-server. El despliegue estaba configurado con Amazon SES; el propietario ha elegido Gmail SMTP
para la aceptación OPS-05. Las copias se hacen con `copia.sh` (`despliegue/copias`).
Cambios locales en el VPS que **no están en ningún repositorio**: `despliegue/auth-server-local.yml`
(`oidc.backchannel.destinations` para `https://gestion.construk.es`, 8 IPs de Cloudflare) y 3 líneas en
`compose.yaml` que lo montan. Si Cloudflare cambia sus IPs, los avisos de logout vuelven a fallar con
`DESTINATION_BLOCKED` (alerta: `auth_outbox_events{status="dead"} > 0`). `despliegue/alta/credenciales.txt` debería
borrarse cuando el propietario guarde esos secretos. Es un entorno de pruebas (palabras del propietario), pero
conviene copia antes de tocarlo y no mostrar secretos.

**Resultados ya medidos**: restaurar el volcado en una base temporal 0,6 s con filas coincidentes; reinicio de
auth-server ~16 s hasta readiness; 50 peticiones/s durante 60 s sobre discovery y JWKS: 3.001 peticiones, 0
errores, p95 40 ms, p99 63 ms; logout back-channel a gestion entregado (3/3).

**Qué falta para cerrar OPS-05** (aceptación del plan): perfil de carga de login/Argon2 y tokens acordado con el
propietario (sin saltar el límite de 10 inicios/min/cuenta); restaurar datos sin resucitar sesiones revocadas y
registrar el objetivo de recuperación; SMTP real con la cuenta Gmail autorizada por el propietario (no SES), TLS
hacia la base de datos y límites de recursos; simulación de caída de base de datos o proxy; restauración de claves
y configuración. Después: pasar a la siguiente tarea pendiente por orden y dependencias (ver tabla del plan) y
cerrar OPS-06.

**Otros pendientes del propietario**: ajustes de GitHub de GOV-01 (apartado anterior), subir al repositorio de
consgest los cambios de `despliegue/` y borrar `credenciales.txt`; REL-01 (0.1.0) solo cuando él lo pida. El
portal tiene un fallo intermitente conocido en el e2e de login (pasa al reintentar; `auth-e2e` ya imprime
diagnósticos).

## Siguiente paso

1. Terminar OPS-05 con lo que falta (arriba) y seguir con la siguiente tarea del plan por orden y dependencias.
2. **REL-01**: publicar 0.1.0 cuando el propietario lo pida (pasos en [RELEASES.md](RELEASES.md)).
