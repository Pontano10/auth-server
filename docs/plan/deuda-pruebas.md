# Deuda de pruebas

Pruebas que se dejaron para el siguiente hito `/estabilizar` (CLAUDE.md §7). Una línea por entrada: área — qué falta — por qué se aplazó. Se vacía en cada hito; lo crítico no se aplaza.

- Portal — login e2e inestable bajo carga de CI — se relanza una vez y se documenta; pendiente buscar la causa.
- P2.13 (registro abierto) — sin e2e de navegador del recorrido completo (solicitud → correo → confirmación) ni carga k6 de `/register/request`; sin PostgreSQL real con `2026-11-19_self_registration.sql`; falta la sección `selfRegistration` en exportar/importar configuración; sin prueba de accesibilidad automatizada de `register.html`. `OperationsEndpointsTest.alertRulesOnlyUseExportedBoundedMetrics` falla al ejecutarse sola (también sin estos cambios: depende de métricas que registran otras pruebas).
- P2.14 (pantalla del portal) — sin e2e de navegador de Aplicación → Seguridad → webhook (activar, rotar, secreto visible una vez); cubierto con pruebas de componente y de servicio. Textos solo en español, como el resto del portal.
- Tanda 2 (P2.14/P2.15) — sin PostgreSQL real (solo H2 en las pruebas) para la migración `2026-11-18_machine_admin_user_events.sql`, sin e2e de navegador ni de HTTPS real al webhook (`postJson` se prueba con el cliente simulado) — la primera ejecución completa será la CI del PR.
- Tanda 2 — falta prueba de carga del bloqueo (`isBlocked` añade una consulta por `/authorize`) — medir con k6 en el hito de estabilización.
- Step-up para clientes — la e2e `tests/e2e/specs/email-smtp/step-up.spec.ts` está escrita pero no se ha ejecutado en local — necesita el stack e2e con Mailpit; su primera ejecución será la CI del PR de la tanda 1.
- Step-up por riesgo sin MFA de política — falta una prueba del recorrido completo por HTTP (contraseña → código → código de autorización) — comparte condición de salida con `acr_values`, que sí la tiene (`StepUpAcrTest`); añadir un caso a `RiskStepUpTest`.
