# Estado vivo del plan de acción de identidad

Punto de reanudación único del [plan](PLAN_ACCION_IDENTIDAD_2026-10-15.md). Se actualiza en cada
incremento; el detalle de cada tarea sigue en su informe `docs/history/PLAN_ACCION_AVANCE_*` y el estado
máquina en el [backlog JSON](plan/identity-action-backlog-2026-10-15.json) (`execution`).

## Situación (20 de octubre de 2026)

- **38 completadas, 3 en curso, 14 pendientes** (55 tareas).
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

## Siguiente paso

1. Siguiente tarea del plan por orden y dependencias (OPS-05 validar entorno, carga, contingencias y restauración; necesita que el propietario elija dominio y máquina).
2. **REL-01**: publicar 0.1.0 cuando el propietario lo pida (pasos en [RELEASES.md](RELEASES.md)).

## Cómo se trabaja

- Una rama/PR por tarea o grupo pequeño; CI (`verify.yml`, `image.yml` + auth-e2e) en verde antes
  de fusionar. Claude fusiona sus PR en verde de este plan (autorizado por el propietario el 19-10-2026); las releases las publica el propietario.
- Al cerrar un incremento: informe `docs/history/PLAN_ACCION_AVANCE_<TAREA>_<fecha>.md`, estado de la tarea y
  `execution` en el backlog JSON, apartado 1 del plan y este documento.
- Ajustes de la forja (protección de ramas, checks obligatorios, borrado de ramas) los hace el
  propietario; se le piden en una línea.
