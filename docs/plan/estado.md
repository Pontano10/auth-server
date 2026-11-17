# Estado del proyecto

Punto de reanudación para cada sesión de IA. Máximo 20 líneas útiles; se actualiza al cerrar cada tanda de trabajo (CLAUDE.md §8.7). El trabajo pendiente vive en [la hoja de ruta](../HOJA_DE_RUTA.md); lo que piden otros proyectos, en [entradas/](entradas/).

- **Actualizado:** 17-11-2026. Versión: `0.1.0-SNAPSHOT` (0.1.0 **sin publicar**, decisión de Cons).
- **Base:** `main` hasta el PR #200 (Maven desde Central). Qué versión corre en el VPS de pruebas no se da por supuesto: **preguntar a Cons o comprobarlo antes de afirmarlo**.
- **En curso:** adopción del método de desarrollo con IA de STARGOLD (CLAUDE.md, estado, entradas, comandos y revisores).
- **Entradas de otros proyectos:** ver [entradas/stargold.md](entradas/stargold.md) (AS-1…AS-7, todas «nueva, por contrastar con el código»).
- **Siguiente (propuesto):** ejecutar `/atender-entrada stargold` para contrastar AS-1…AS-7 con el código y colocarlas en la hoja; después, lo desbloqueado de mayor prioridad de la hoja.
- **Pendiente de Cons** (detalle en la hoja): decisiones P2.8, P2.11-C, P3.9; ajustes de GitHub (GOV-01/P3.8); credenciales del SDK (SDK-01); CONS-02; proveedor externo real (Google); 0.1.0.
- **Riesgos abiertos:** CI de ~1 h por PR (agrupar); prueba inestable del login del portal en e2e; cambios mergeados sin desplegar (confirmar con Cons).
