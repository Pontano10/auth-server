# Estado vivo del plan de acción de identidad

Punto de reanudación único del [plan](PLAN_ACCION_IDENTIDAD_2026-10-15.md). Se actualiza en cada
incremento; el detalle de cada tarea sigue en su informe `PLAN_ACCION_AVANCE_*` y el estado
máquina en el [backlog JSON](plan/identity-action-backlog-2026-10-15.json) (`execution`).

## Situación (18 de octubre de 2026)

- **21 completadas, 3 en curso, 31 pendientes** (55 tareas).
- En curso: **BAS-03** (aceptación de forja), **BAS-05** (solo falta que el propietario marque
  `Verify / verify` y el check de base de datos como obligatorios en `main`) y **BAS-07**.
- **MFA-03** completada: servidor en auth-server PR #8 ([avance](PLAN_ACCION_AVANCE_MFA03_2026-10-18.md))
  y aviso de reautenticación en portal-admin PR #11.
- **BAS-07**: auth-e2e PR #4 puso la matriz al día (auth-server en Java 25). Falta que cada imagen
  de `main` proponga su versión a `versions.yml`: auth-e2e PR #6 (bump acepta `sha-<commit>` y,
  además, levanta PostgreSQL o MariaDB según el esquema de la imagen), portal-admin PR #12 y,
  después, el mismo envío en `image.yml` de auth-server.
- auth-server PR #9 (migración a PostgreSQL, de otra sesión) necesita auth-e2e PR #6 para su e2e.

## Siguiente paso

1. **BAS-07**: tras fusionar auth-e2e #6 y portal-admin #12, añadir el envío de imágenes de
   `main` en `image.yml` de auth-server; entonces se marca completada.
2. **GOV-01** y **BAS-06** (equivalentes Linux de los runners PowerShell).

## Cómo se trabaja

- Una rama/PR por tarea o grupo pequeño; CI (`verify.yml`, `image.yml` + auth-e2e) en verde antes
  de pedir revisión. El propietario fusiona.
- Al cerrar un incremento: informe `PLAN_ACCION_AVANCE_<TAREA>_<fecha>.md`, estado de la tarea y
  `execution` en el backlog JSON, apartado 1 del plan y este documento.
- Ajustes de la forja (protección de ramas, checks obligatorios, borrado de ramas) los hace el
  propietario; se le piden en una línea.
