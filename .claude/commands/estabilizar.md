---
description: Hito de estabilización - verificación completa, revisores, deuda de pruebas y evidencia (antes de desplegar o de una release)
---
Hito de estabilización según CLAUDE.md §7 y §11 (alcance opcional: $ARGUMENTS). No despliega ni publica nada.

1. Actualiza con `main`, marca «estabilización en curso» en `docs/plan/estado.md`.
2. Ejecuta la verificación completa (`npm run verify`, `npm run e2e`; conformidad e interoperabilidad OIDC si hubo cambios de protocolo; k6 si cambió el camino caliente). Filtra la salida a fallos y cifras. En la nube sin JDK 25/Docker, lanza las ejecuciones de CI y lee los checks.
3. Corrige fallos y sube cobertura (el umbral del 95 % de líneas del servidor no se baja), priorizando `docs/plan/deuda-pruebas.md`. Nunca desactives una prueba.
4. Lanza en paralelo `revisor-seguridad`, `revisor-tecnico` y `revisor-contratos` (y `revisor-ux` si hubo cambios de interfaz) sobre los cambios desde el último hito. Corrige lo grave y medio; lo menor, a la hoja o a la deuda.
5. Actualiza evidencias y matriz ASVS (`docs/security/`), indicando el **nivel** de cada evidencia (local/CI/staging/producción), `CHANGELOG`, `estado.md`.
6. Un PR agrupado. Respuesta en ≤ 15 líneas: cifras, hallazgos corregidos, lo pendiente y si recomiendas pedir el despliegue.
