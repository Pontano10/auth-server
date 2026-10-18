# Estado vivo del plan de acción de identidad

Punto de reanudación único del [plan](PLAN_ACCION_IDENTIDAD_2026-10-15.md). Se actualiza en cada
incremento; el detalle de cada tarea sigue en su informe `PLAN_ACCION_AVANCE_*` y el estado
máquina en el [backlog JSON](plan/identity-action-backlog-2026-10-15.json) (`execution`).

## Situación (18 de octubre de 2026)

- **20 completadas, 3 en curso, 32 pendientes** (55 tareas).
- En curso: **BAS-03** (aceptación de forja) y **BAS-05** (solo falta que el propietario marque
  `Verify / verify` y `Verify / mariadb` como checks obligatorios de `main`).
- **MFA-03** en curso: servidor hecho ([avance](PLAN_ACCION_AVANCE_MFA03_2026-10-18.md)); falta el portal.
- Incrementos recientes: [BAS-05 + SEC-01](PLAN_ACCION_AVANCE_BAS05_SEC01_2026-10-18.md); BAS-07 en auth-e2e PR #4.

## Siguiente paso

1. **MFA-03 (portal)**: aviso y botón de reautenticación comunes en portal-admin.
2. **BAS-07**: marcar completada al fusionar auth-e2e PR #4 (matriz con auth-server actual).
3. **BAS-06**: equivalentes Linux de los runners PowerShell; `scripts/verify_mariadb.sh` ya cubre
   la parte MariaDB.

## Cómo se trabaja

- Una rama/PR por tarea o grupo pequeño; CI (`verify.yml`, `image.yml` + auth-e2e) en verde antes
  de pedir revisión. El propietario fusiona.
- Al cerrar un incremento: informe `PLAN_ACCION_AVANCE_<TAREA>_<fecha>.md`, estado de la tarea y
  `execution` en el backlog JSON, apartado 1 del plan y este documento.
- Ajustes de la forja (protección de ramas, checks obligatorios, borrado de ramas) los hace el
  propietario; se le piden en una línea.
