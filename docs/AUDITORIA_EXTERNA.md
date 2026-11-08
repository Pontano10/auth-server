# Auditoría hacia un colector externo (P2.4)

La tabla `audit_log` sigue siendo la evidencia primaria (append-only). Opcionalmente, el servidor puede **enviar una copia** de cada evento a un colector (SIEM) por HTTP. Está desactivado mientras no se configure la URL.

## Configuración

| Variable | Propiedad | Por defecto | Significado |
| --- | --- | --- | --- |
| `AUDIT_FORWARD_URL` | `audit.forward.url` | vacío (desactivado) | Destino `https://…`. `http://` solo se admite con `allow-insecure`, para pruebas. |
| `AUDIT_FORWARD_TOKEN` | `audit.forward.token` | vacío | Se envía como `Authorization: Bearer …`. No se escribe en logs. |
| `AUDIT_FORWARD_BATCH_SIZE` | `audit.forward.batch-size` | 200 | Eventos por petición (1–1000). |
| `AUDIT_FORWARD_TIMEOUT` | `audit.forward.timeout` | 10 s | Tiempo máximo por petición. |
| `AUDIT_FORWARD_SETTLE` | `audit.forward.settle` | 10 s | Un evento espera este tiempo antes de enviarse, para no saltarse filas de transacciones lentas. |
| `AUDIT_FORWARD_INTERVAL` | `audit.forward.interval` | 30 s | Pausa entre pasadas. |

Requiere la migración `apps/auth-server/db/2026-11-07_audit_forward.sql` (tabla `audit_forward_cursor`; también está en `schema.sql`). `desplegar-auth.sh` aplica las migraciones nuevas antes del esquema.

## Garantías

- **Orden:** por fecha y, a igualdad, por id. Una pasada envía hasta 10 lotes.
- **Entrega al menos una vez:** el cursor solo avanza cuando el colector responde 2xx. Si el destino cae, el lote se repite en la pasada siguiente; tras un reinicio se continúa desde el cursor. El colector debe **deduplicar por `id`**.
- **Sin redirecciones:** una respuesta 3xx cuenta como fallo.
- **Caída del destino:** no afecta al login ni a la auditoría local. Se cuenta en `auth.audit.forward.failures` y los eventos enviados en `auth.audit.forward.sent`; la alerta `AuthAuditForwardFailing` (`deploy/monitoring/alerts.yml`) avisa si fallan más de 3 envíos en 15 minutos. Si el atraso supera la retención de auditoría (1 año) se perderían eventos del destino, no de la base local.
- **Datos:** se envían tal cual los campos de auditoría (`details` puede incluir identificadores de usuario). Usa un destino de confianza y TLS.

## Formato

```json
{"source":"auth-server","events":[{"id":"…","time":"2026-11-07T00:00:00Z","actor":"…","action":"CREATE_APP","targetType":"APP","targetId":"…","appCode":null,"details":null,"requestId":"…"}]}
```

## Pendiente

Transporte syslog y firma de lotes.
