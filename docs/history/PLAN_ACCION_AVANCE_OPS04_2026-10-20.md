# Avance OPS-04: limpieza y retención seguras (20-10-2026)

- `RetentionService` se ejecuta cada 15 minutos y borra en lotes acotados, cada uno en su transacción;
  un pase interrumpido se retoma en el siguiente y repetirlo no cambia nada.
- Las familias de refresh se borran una a una con el mismo bloqueo usuario→familia que un refresh y solo
  7 días después de su caducidad absoluta: hasta entonces un refresh repetido se sigue rechazando.
- Grants, vínculos y sesiones OP se borran tras el mismo periodo y solo si nada los referencia.
- Códigos, retos passkey, avisos y códigos de recuperación: un día tras caducar. Outbox: 7 días (entregado)
  y 30 (muerto); los pendientes nunca. Eventos de login 180 días, auditoría 365 (activando el modo de
  purga de PostgreSQL solo en esa transacción).
- Índices de caducidad, métricas `auth_retention_deleted_total{table}` y `auth_retention_last_success`,
  alerta `AuthRetentionStale` y sección en [OPERATIONS.md](../OPERATIONS.md#retención-y-limpieza-ops-04).
- Pruebas: `RetentionServiceTest` (gracia, idempotencia, outbox, lotes) y `RetentionServiceUnitTest`.

## Fuera de esta tarea

- Ajustar tamaños de lote con volúmenes reales en staging (OPS-05).
