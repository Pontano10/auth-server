# Estado vivo del plan de acción de identidad

Punto de reanudación único del [plan](PLAN_ACCION_IDENTIDAD_2026-10-15.md). Se actualiza en cada
incremento; el detalle de cada tarea sigue en su informe `PLAN_ACCION_AVANCE_*` y el estado
máquina en el [backlog JSON](plan/identity-action-backlog-2026-10-15.json) (`execution`).

## Situación (18 de octubre de 2026)

- **20 completadas, 2 en curso, 33 pendientes** (55 tareas).
- En curso: **BAS-03** (aceptación de forja) y **BAS-05** (solo falta que el propietario marque
  `Verify / verify` y `Verify / mariadb` como checks obligatorios de `main`).
- Último incremento: [BAS-05 + SEC-01](PLAN_ACCION_AVANCE_BAS05_SEC01_2026-10-18.md).

## Siguiente paso

1. **BAS-07**: incluir auth-e2e en el plan y actualizar `versions.yml` (fija `sha-239c839`, anterior
   a Java 25). Independiente del modelo; puede ir en paralelo con GOV-01.
2. **MFA-03**: step-up para operaciones privilegiadas (siguiente tarea de implementación).
3. **BAS-06**: equivalentes Linux de los runners PowerShell; `scripts/verify_mariadb.sh` ya cubre
   la parte MariaDB.

## Cómo se trabaja

- Una rama/PR por tarea o grupo pequeño; CI (`verify.yml`, `image.yml` + auth-e2e) en verde antes
  de pedir revisión. El propietario fusiona.
- Al cerrar un incremento: informe `PLAN_ACCION_AVANCE_<TAREA>_<fecha>.md`, estado de la tarea y
  `execution` en el backlog JSON, apartado 1 del plan y este documento.
- Ajustes de la forja (protección de ramas, checks obligatorios, borrado de ramas) los hace el
  propietario; se le piden en una línea.
