# Avance MFA-03: step-up para operaciones privilegiadas (incremento de servidor)

Fecha: **18 de octubre de 2026**. Estado: **MFA-03 en curso**; servidor completado, falta el
aviso común de reautenticación en portal-admin y su aceptación de navegador.

## Entrega

- `PrivilegedStepUp` según el [ADR 0017](../adr/0017-step-up-operaciones-privilegiadas.md): contraseña
  reciente (5 min) sobre la concesión persistida, sesión OP viva y época vigente; MFA reciente
  cuando el actor tiene segundo factor. Auditoría `STEP_UP` con acción, nivel y `step-up-v1`.
- Aplicado a claves de firma, clientes, administradores de aplicación, roles y edición de usuarios,
  tarjeta de coordenadas y políticas de seguridad.

## Validación

- `FactorRecoveryTest`: evidencia fresca en ambos niveles (auditada), concesión caducada,
  factor inscrito tras emitir el token y rotación de claves sin step-up (403).
- Batería completa local (JDK 21): 694 pruebas, cobertura ≥ 90%, SpotBugs sin altos.
- Las pruebas de API con tokens simulados sustituyen el step-up por un mock; la evidencia real se
  prueba con logins completos.

## Pendiente

- portal-admin: aviso y botón de reautenticación en todas las pantallas cubiertas.
- `acr`: no se emite hasta definir un catálogo verificable (criterio de aceptación 2).
