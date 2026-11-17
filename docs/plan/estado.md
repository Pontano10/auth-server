# Estado del proyecto

Punto de reanudación para cada sesión de IA. Máximo 20 líneas útiles; se actualiza al cerrar cada tanda de trabajo (CLAUDE.md §8.7). El trabajo pendiente vive en [la hoja de ruta](../HOJA_DE_RUTA.md); lo que piden otros proyectos, en [entradas/](entradas/).

- **Actualizado:** 17-11-2026. Versión: `0.1.0-SNAPSHOT` (0.1.0 **sin publicar**, decisión de Cons).
- **Base:** `main` hasta el PR #201 (método de desarrollo con IA). Qué versión corre en el VPS de pruebas no se da por supuesto: **preguntar a Cons o comprobarlo antes de afirmarlo**.
- **Hecho (17-11):** `/atender-entrada stargold`: AS-1…AS-7 contrastadas con el código y colocadas en la hoja (P2.13–P2.17, más P2.12 y P3.3). Solo documentación, en la rama `claude/entrada-stargold` (sin PR hasta que Cons lo pida). Nada implementado todavía.
- **Entradas de otros proyectos:** [entradas/stargold.md](entradas/stargold.md): todas «Planificada», con evidencia y reparto en 4 tandas. Hallazgo: `acr` no se emite ni se lee `acr_values`, aunque STARGOLD lo daba por hecho.
- **Siguiente (propuesto):** tanda 1 con `/siguiente-tarea P2.16` (step-up: `acr`, `acr_values`, guía y e2e), después P2.17 y la nota de P3.3 en el mismo PR. La parte *first-party* de P2.17 espera la confirmación de DA-03.
- **Pendiente de Cons** (detalle en la hoja): **DA-03** (cliente propio sin pantalla de consentimiento) y DA-02, DA-04–DA-06 por confirmar; decisiones P2.8, P2.11-C, P3.9; ajustes de GitHub (GOV-01/P3.8); credenciales del SDK (SDK-01); CONS-02; proveedor externo real (Google); 0.1.0.
- **Riesgos abiertos:** CI de ~1 h por PR (agrupar); prueba inestable del login del portal en e2e; cambios mergeados sin desplegar (confirmar con Cons).
