# Estado del proyecto

Punto de reanudación para cada sesión de IA. Máximo 20 líneas útiles; se actualiza al cerrar cada tanda de trabajo (CLAUDE.md §8.7). El trabajo pendiente vive en [la hoja de ruta](../HOJA_DE_RUTA.md); lo que piden otros proyectos, en [entradas/](entradas/).

- **Actualizado:** 17-11-2026. Versión: `0.1.0-SNAPSHOT` (0.1.0 **sin publicar**, decisión de Cons).
- **Base:** `main` hasta el PR #201 (método de desarrollo con IA). Qué versión corre en el VPS de pruebas no se da por supuesto: **preguntar a Cons o comprobarlo antes de afirmarlo**.
- **Hecho (17-11):** entrada de STARGOLD contrastada y planificada. Tanda 1 en la rama `claude/entrada-stargold` (**sin PR ni despliegue**): step-up para clientes (`acr`, `acr_values`, guía; AS-4), nota de aislamiento (AS-7) y ejemplo de logout en desarrollo (parte de AS-5).
- **Entradas de otros proyectos:** [entradas/stargold.md](entradas/stargold.md). Probado en local: `StepUpAcrTest` y 458 pruebas vecinas del servidor. **No ejecutado:** la e2e `email-smtp/step-up.spec.ts` (solo CI) ni la suite completa.
- **Siguiente (propuesto):** terminar P2.17 (documento exportable de `marketplace`, siembra y `compose`; *first-party* si Cons confirma DA-03) y abrir **un solo PR** de la tanda 1. Después, tanda 2 (P2.15 + P2.14).
- **Pendiente de Cons** (detalle en la hoja): **DA-03** (cliente propio sin pantalla de consentimiento) y DA-02, DA-04–DA-06 por confirmar; decisiones P2.8, P2.11-C, P3.9; ajustes de GitHub (GOV-01/P3.8); credenciales del SDK (SDK-01); CONS-02; proveedor externo real (Google); 0.1.0.
- **Riesgos abiertos:** CI de ~1 h por PR (agrupar); prueba inestable del login del portal en e2e; cambios mergeados sin desplegar (confirmar con Cons).
