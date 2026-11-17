# Deuda de pruebas

Pruebas que se dejaron para el siguiente hito `/estabilizar` (CLAUDE.md §7). Una línea por entrada: área — qué falta — por qué se aplazó. Se vacía en cada hito; lo crítico no se aplaza.

- Portal — login e2e inestable bajo carga de CI — se relanza una vez y se documenta; pendiente buscar la causa.
- Step-up para clientes — la e2e `tests/e2e/specs/email-smtp/step-up.spec.ts` está escrita pero no se ha ejecutado en local — necesita el stack e2e con Mailpit; su primera ejecución será la CI del PR de la tanda 1.
- Step-up por riesgo sin MFA de política — falta una prueba del recorrido completo por HTTP (contraseña → código → código de autorización) — comparte condición de salida con `acr_values`, que sí la tiene (`StepUpAcrTest`); añadir un caso a `RiskStepUpTest`.
