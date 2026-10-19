# Estado vivo del plan de acción de identidad

Punto de reanudación único del [plan](PLAN_ACCION_IDENTIDAD_2026-10-15.md). Se actualiza en cada
incremento; el detalle de cada tarea sigue en su informe `docs/history/PLAN_ACCION_AVANCE_*` y el estado
máquina en el [backlog JSON](plan/identity-action-backlog-2026-10-15.json) (`execution`).

## Situación (19 de octubre de 2026)

- **21 completadas, 4 en curso, 30 pendientes** (55 tareas).
- En curso:
  - **BAS-03**: aceptación de forja; se cierra con BAS-06.
  - **BAS-05**: falta que el propietario marque `Verify / verify` y el check de base de datos
    como obligatorios en `main`.
  - **BAS-07**: fusionados auth-e2e #6, portal-admin #12 y auth-server #10; cada imagen de `main`
    pide a auth-e2e un PR `bump/<componente>-main`. Se cierra cuando aparezca el primero
    (requiere el secreto `AUTH_E2E_DISPATCH_TOKEN` en auth-server y portal-admin).
  - **GOV-01**: hechos en el repositorio `SECURITY.md`, `CODEOWNERS` y el traslado de los
    informes fechados a [docs/history/](history/). Faltan los ajustes de la forja (abajo).
- auth-server PR #9 (migración a PostgreSQL, de otra sesión): su e2e ya funciona con auth-e2e #6.

## Pendiente del propietario (forja)

En los cuatro repositorios:
1. Proteger `main` con checks obligatorios: en auth-server `Verify / verify`, el check de base de
   datos (`mariadb`, o `postgresql` tras el PR #9) y `Image / e2e / e2e`.
2. Activar *Automatically delete head branches* y borrar las ramas ya fusionadas.
3. En auth-e2e y auth-rs-lib, *Allow GitHub Actions to create and approve pull requests*.
4. Activar *Private vulnerability reporting* (lo usa `SECURITY.md`).

## Siguiente paso

1. **BAS-06**: equivalentes Linux de `scripts/verify*.ps1` reutilizados por CI y rutas relativas
   al repositorio en la documentación viva.

## Cómo se trabaja

- Una rama/PR por tarea o grupo pequeño; CI (`verify.yml`, `image.yml` + auth-e2e) en verde antes
  de pedir revisión. El propietario fusiona.
- Al cerrar un incremento: informe `docs/history/PLAN_ACCION_AVANCE_<TAREA>_<fecha>.md`, estado de la tarea y
  `execution` en el backlog JSON, apartado 1 del plan y este documento.
- Ajustes de la forja (protección de ramas, checks obligatorios, borrado de ramas) los hace el
  propietario; se le piden en una línea.
