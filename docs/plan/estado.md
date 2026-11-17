# Estado del proyecto

Punto de reanudación para cada sesión de IA. Máximo 20 líneas útiles; se actualiza al cerrar cada tanda de trabajo (CLAUDE.md §8.7). El trabajo pendiente vive en [la hoja de ruta](../HOJA_DE_RUTA.md); lo que piden otros proyectos, en [entradas/](entradas/).

- **Actualizado:** 17-11-2026. Versión: `0.1.0-SNAPSHOT` (0.1.0 **sin publicar**, decisión de Cons).
- **Base:** `main` hasta el PR #203 (tandas 1 y 2 de STARGOLD ya fusionadas). Qué versión corre en el VPS de pruebas no se da por supuesto: **preguntar a Cons o comprobarlo antes de afirmarlo**.
- **Hecho (17-11):** en la rama `claude/entrada-stargold-t3` (**sin PR ni despliegue**): pantalla del portal del webhook de eventos de usuario (Aplicación → Seguridad; P2.14 cerrada) y el primer secreto se devuelve al activar. Probado en local: `UserEventWebhookTest` (6), `MachineAdminApiTest` (4), las 202 del portal, `ng build`, `verify:capabilities` y `verify:contracts`. **No ejecutado:** e2e de navegador, suite completa del servidor, PostgreSQL real con la migración `2026-11-18_machine_admin_user_events.sql` (tampoco corrida aún en CI).
- **Entradas de otros proyectos:** [entradas/stargold.md](entradas/stargold.md). Quedan AS-1 (P2.13), AS-6 (P2.12) y la siembra de ejemplo de AS-5.
- **Hecho (17-11, tras acordar acumular):** propuesta de diseño y modelo de amenazas de P2.13 en [REGISTRO_ABIERTO.md](REGISTRO_ABIERTO.md), sin codificar. Es documentación: no cambia nada que ejecutar.
- **Siguiente (propuesto):** Cons revisa la sección «A decidir» de la propuesta; después se implementa P2.13 y se abre **un solo PR** con P2.14-portal + P2.13.
- **Pendiente de Cons** (detalle en la hoja): **DA-03** (cliente propio sin pantalla de consentimiento) y DA-02, DA-04–DA-06 por confirmar; decisiones P2.8, P2.11-C, P3.9; ajustes de GitHub (GOV-01/P3.8); credenciales del SDK (SDK-01); CONS-02; proveedor externo real (Google); 0.1.0.
- **Riesgos abiertos:** CI de ~1 h por PR (agrupar); prueba inestable del login del portal en e2e; cambios mergeados sin desplegar (confirmar con Cons).
