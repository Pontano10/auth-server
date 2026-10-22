# Avance OPS-06 — aceptación, riesgos residuales y documentación viva

Fecha: **22 de octubre de 2026**. Estado del entregable: **completado**. El cierre cubre el
dossier, el triage inicial y la actualización documental; **no acepta una release, no certifica
OIDC y no declara ASVS L3**.

## Entregado

- Dossier fechado con evidencias locales, staging, límites, decisión de release y acciones que
  siguen abiertas: [`docs/security/ACCEPTANCE_DOSSIER_2026-10-22.md`](../security/ACCEPTANCE_DOSSIER_2026-10-22.md).
- `SECURITY_PROGRAM.md` actualizado. El baseline y CSV del 7 de octubre se archivaron con fecha;
  el CSV actual incluye una decisión, estado, responsable y razón para cada fila y se regenera con
  `scripts/export_static_findings.py`.
- Se corrigieron mensajes dinámicos de excepción en logs BFF y en el handler de recursos del
  portal; también se hicieron explícitos algunos límites de entrada, comparación por locale y
  manejo de `null`, con regresiones para `padLeftZeros`.
- Se alinearon el ADR 0018, `OIDC_CONFIGURATION.md`, `OPERATIONS.md` y `RELEASES.md` con el BFF
  confidencial vigente y el estado de staging. Se retiró la descripción obsoleta del portal como
  cliente público.
- Se actualizaron README y evidencia en los otros repositorios mediante PR separados.

## Verificación

- auth-server, JDK 25, `mvnw -B -ntp -Psecurity-audit clean verify spotbugs:spotbugs`: build
  correcto; 771 pruebas, 0 fallos, 0 errores, 1 omitida; 96,47 % líneas y 90,07 % ramas. Pasó el
  gate de 90 %.
- SpotBugs: 334 observaciones (103 P2, 231 P3), 0 P1, 0 clases ausentes y 0 errores de análisis;
  `scripts/check_static_analysis.py` pasó. El inventario nuevo conserva las 334 filas.
- auth-rs-lib con JDK 25 y compilación `--release 21`: `mvnw clean verify` correcto; 48 pruebas,
  sin fallos ni omitidas.
- Portal-admin PR #16 pasó `repository`, `verify`, `image`, E2E real y `verified` antes de la
  fusión.
- La auditoría npm completa y runtime del portal quedaron en cero tras el parche Vite 8.3.4 del
  PR #15. OSV consultó 154 coordenadas públicas del servidor y 38 de la biblioteca, sin avisos.

## PRs de los repositorios consumidores

| Repositorio | PR | Estado | Commit de merge |
| --- | --- | --- | --- |
| portal-admin, parche SEC-02 | [#15](https://github.com/construk/portal-admin/pull/15) | Fusionado; checks de imagen y E2E aprobados | `88d834b316d5f92b4c2ce99112aff6824ec5cadb` |
| auth-rs-lib, alcance de verificación | [#11](https://github.com/construk/auth-rs-lib/pull/11) | Fusionado; `repository`, `unit` y `verified` aprobados | `b0c9e5269c9b96d24484bf4aff7892bcca6ebda8` |
| portal-admin, documentación | [#16](https://github.com/construk/portal-admin/pull/16) | Fusionado; todos los checks requeridos en verde | `f72c26d7be77ffa7bce55e4bb9b1af0afa876528` |

## Límites y siguiente paso

El análisis actual no elimina todos los riesgos. 176 observaciones requieren revisión contextual
de código, aplazada para una etapa posterior; 130 son marcadores de inventario de endpoints; 28
tienen controles, alcance o ausencia de impacto documentados. En ASVS 5.0.0, 333 controles tienen
aplicabilidad por determinar y 12 N/A propuestos, todos pendientes de revisión/verificación. No se
ejecutaron certificación oficial OIDC ni pentest independiente. OPS-05 solo aporta evidencia de
staging y no demuestra HA ni capacidad de producción.

El siguiente trabajo del plan es **CLU-01, compartir sesiones y límites con aislamiento**. GOV-01
y REL-01 siguen abiertos; la primera publicación 0.1.0 continúa a decisión del propietario.
