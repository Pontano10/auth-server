# Estado del proyecto

Punto de reanudación para cada sesión de IA. Máximo 20 líneas útiles; se actualiza al cerrar cada tanda de trabajo (CLAUDE.md §8.7). El trabajo pendiente vive en [la hoja de ruta](../HOJA_DE_RUTA.md); lo que piden otros proyectos, en [entradas/](entradas/).

- **Actualizado:** 18-11-2026. Versión: `0.1.0-SNAPSHOT` (0.1.0 **sin publicar**, decisión de Cons).
- **Base:** `main` hasta el PR #201 (método de desarrollo con IA). Qué versión corre en el VPS de pruebas no se da por supuesto: **preguntar a Cons o comprobarlo antes de afirmarlo**.
- **Hecho (17-11):** tanda 1 de STARGOLD en la rama `claude/entrada-stargold` (**sin PR ni despliegue**): step-up para clientes (AS-4), nota de aislamiento (AS-7) y AS-5 salvo la siembra de ejemplo (cliente propio con DA-03 confirmada, documento `config/apps/marketplace.json`, logout en desarrollo).
- **Entradas de otros proyectos:** [entradas/stargold.md](entradas/stargold.md). Probado en local: pruebas afectadas del servidor y las 198 del portal, validadores de catálogo y contrato. **No ejecutado:** e2e de navegador (incluida `email-smtp/step-up.spec.ts`), suite completa del servidor ni PostgreSQL real con la migración nueva.
- **Hecho (18-11):** tanda 1 ya en `main` (#202). Tanda 2 en la rama `claude/entrada-stargold-t2` (**sin PR ni despliegue**): API de máquina para bloquear/desbloquear/cerrar sesiones en la app (P2.15, AS-3) y webhook firmado de eventos de usuario (P2.14, AS-2; falta su pantalla de portal). Probado en local con H2: `MachineAdminApiTest`, `UserEventWebhookTest` y afectadas (210 pruebas). **No ejecutado:** PostgreSQL real con la migración `2026-11-18_machine_admin_user_events.sql`, e2e, suite completa, carga.
- **Siguiente (propuesto):** abrir **un solo PR** de la tanda 2 y dejar que la CI ejecute lo no probado; después, tanda 3 (P2.13 registro abierto, con propuesta de diseño antes de codificar).
- **Pendiente de Cons** (detalle en la hoja): **DA-03** (cliente propio sin pantalla de consentimiento) y DA-02, DA-04–DA-06 por confirmar; decisiones P2.8, P2.11-C, P3.9; ajustes de GitHub (GOV-01/P3.8); credenciales del SDK (SDK-01); CONS-02; proveedor externo real (Google); 0.1.0.
- **Riesgos abiertos:** CI de ~1 h por PR (agrupar); prueba inestable del login del portal en e2e; cambios mergeados sin desplegar (confirmar con Cons).
