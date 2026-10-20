# Avance OPS-02: métricas, alertas y auditoría operativa (20-10-2026)

Entregado en tres PR (#34, #35 y el de cierre).

## Salud y métricas (#34)

- Actuator en el puerto de gestión `AUTH_MANAGEMENT_PORT` (8081), no publicado en el proxy. Solo
  `health` (liveness y readiness) y `prometheus`; sin detalles en las respuestas.
- Readiness comprueba la base de datos, que haya exactamente una clave de firma activa y publicada, y
  que el outbox se pueda leer. El `HEALTHCHECK` de la imagen usa readiness en lugar de Discovery.
- Gauges del outbox: eventos pendientes y muertos, y antigüedad del pendiente más viejo.

## Métricas de seguridad y alertas (#35)

- Contadores `auth_login_factor_total{factor,outcome}`, `auth_tokens_issued_total{grant_type}`,
  `auth_refresh_reuse_total`, `auth_rate_limited_total{endpoint}` y `auth_outbox_handler_failures_total`.
  Todas las etiquetas salen de conjuntos fijos; un tipo desconocido se agrupa en `OTHER`.
- Reglas de Prometheus en `deploy/monitoring/alerts.yml`. Un test simula los eventos y comprueba que
  cada métrica que usan las reglas se exporta sin identidades.
- Un fallo de un handler del outbox registra el id del evento, su tipo y la clase de la excepción.

## Auditoría (cierre)

- Id de petición (`X-Request-Id`) en el log, la respuesta y `audit_log.request_id`.
- `audit_log` solo de inserción en PostgreSQL (trigger); el borrado queda reservado a la retención de
  OPS-04 mediante `SET LOCAL auth.audit_purge = 'on'`.
- Exportación `GET /admin/superadmin/audit` acotada (ventana `[from, to)`, máximo 1000 filas), solo
  superadmin y auditada.

## Pendiente fuera de esta tarea

- Montar Prometheus y Alertmanager en un staging real y disparar las alertas allí (OPS-05).
- Retención de la auditoría (OPS-04).
