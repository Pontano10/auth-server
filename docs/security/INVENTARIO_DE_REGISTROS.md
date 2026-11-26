# Inventario de registros (ASVS V16)

Qué registra Auth Server, dónde, en qué formato, quién puede leerlo y cuánto se guarda. Es la referencia de los controles ASVS 5.0.0 V16.1.1 y V16.2.3: el servidor solo escribe o envía registros a los destinos de esta tabla. Si se añade un destino, se añade aquí en el mismo PR.

Revisado el 26-11-2026 sobre `main` (después de #213). Es evidencia **local** (código y configuración del repositorio), no de producción.

## Destinos

| Capa | Qué se registra | Formato | Dónde | Acceso | Retención |
|---|---|---|---|---|---|
| Log del servicio | Arranque, errores inesperados, avisos de seguridad (`security_refusal` para cada 403/429, caída del estado compartido, fallos de entrega del outbox y del reenvío de auditoría) | Texto de Logback: fecha ISO 8601 con zona, nivel, `[requestId]`, logger y mensaje. JSON opcional con `LOGGING_STRUCTURED_FORMAT_CONSOLE=ecs` (estándar de Spring Boot) | Salida estándar del contenedor; en el VPS, controlador `json-file` de Docker | Quien administre Docker en el host | En el VPS, 5 ficheros de 10 MB (`deploy/vps/compose.yaml`); se pierde al recrear el contenedor |
| `audit_log` (PostgreSQL) | Acciones administrativas y sensibles: cambios de aplicaciones, clientes, roles, usuarios, límites, claves, importaciones, exportaciones de auditoría, step-up por riesgo | Columnas: `created_at` (timestamptz), `actor`, `action`, `target_type`, `target_id`, `app_code`, `details`, `request_id` | Base `auth` | Superadministrador por `GET /admin/superadmin/audit` (y esa lectura se audita como `AUDIT_EXPORT`); cuenta de servicio de la BD | 365 días (`retention.audit-log`). Solo inserción: un trigger rechaza `UPDATE` y `DELETE` salvo la purga de retención |
| `oidc_auth_login_event` | Cada intento de contraseña, MFA, reenvío y desbloqueo, correcto o fallido, con motivo | Columnas; IP y navegador como HMAC con `AUTH_AUDIT_PEPPER` | Base `auth` | Servidor (bloqueos, señales de riesgo, paneles del portal) | 180 días (`retention.login-events`) |
| `oidc_auth_success_login` | Accesos correctos por cliente, con huellas de dispositivo | Columnas; IP y navegador en HMAC | Base `auth` | Servidor y la propia persona (sus sesiones) | IP y navegador se vacían a los 180 días |
| Métricas | Contadores sin identidades (factores, tokens, límites, CORS, rechazos 403/429 en `auth.security.refusals`, outbox, retención, reenvío) | Prometheus | Puerto de gestión `8081`, solo `health` y `prometheus` | Quien alcance ese puerto (no se publica por el túnel) | La del Prometheus que lo recoja |
| Colector externo (opcional) | Copia de `audit_log` | JSON por HTTPS ([AUDITORIA_EXTERNA.md](../AUDITORIA_EXTERNA.md)) | `AUDIT_FORWARD_URL`; apagado si está vacío | El del colector | La del colector |

No son registros, pero salen del servidor: los avisos a consumidores (Back-Channel Logout, webhooks de eventos de usuario) por el outbox, y el correo. Ninguno lleva credenciales.

El portal (Angular) no envía registros a ningún sitio; solo usa la consola del navegador en desarrollo. PostgreSQL (`infra-db`) escribe su propio log en Docker sin tope: añadir la rotación requiere recrear la base con `desplegar-db.sh` (pendiente, por orden de Cons).

## Reglas

- **Nunca** se registran contraseñas, códigos, tokens, secretos de cliente, enlaces de un solo uso ni la cadena de consulta de una URL. La IP y el navegador solo se guardan como HMAC (`docs/PRIVACIDAD.md`).
- `security_refusal` identifica a quien llama solo por el `sub` de su token (id de usuario o de cliente), o como `session` o `anonymous`; nunca por correo. Los segmentos de la ruta con `@` se enmascaran.
- Un valor que venga del cliente solo entra en el log saneado: el `X-Request-Id` ajeno se acepta solo si es un token corto `[A-Za-z0-9._-]`, y la ruta de `security_refusal` sustituye cualquier otro carácter por `?`, de modo que nadie puede partir una línea (V16.4.1). El formato JSON lo garantiza por construcción para todo el log.
- `security_refusal` tiene un tope de 60 líneas por minuto e instancia; el resto se cuenta en la métrica y se resume en una línea `security_refusal_suppressed`.
- Las horas de la base son `timestamptz` y las del log llevan zona; el contenedor usa el reloj del host (UTC en el VPS).
- El `requestId` enlaza una línea del log con su fila de `audit_log`.

## Controles V16 (resumen)

La clasificación con evidencia está en [asvs-controls.csv](asvs-controls.csv). Estados usados en esta revisión: `IMPLEMENTADO_EVIDENCIA_LOCAL` (código y prueba en el repositorio; falta evidencia de staging o producción), `PARCIAL` (cubre una parte; la brecha está en la justificación) y `BRECHA`.

| Control | Estado | Brecha o nota |
|---|---|---|
| 16.1.1 Inventario | IMPLEMENTADO_EVIDENCIA_LOCAL | Este documento |
| 16.2.1 Metadatos (cuándo, dónde, quién, qué) | IMPLEMENTADO_EVIDENCIA_LOCAL | |
| 16.2.2 Hora sincronizada y con zona | PARCIAL | La sincronización NTP del host no está verificada |
| 16.2.3 Solo destinos inventariados | IMPLEMENTADO_EVIDENCIA_LOCAL | |
| 16.2.4 Formato legible por el procesador | PARCIAL | JSON disponible pero apagado; no hay procesador de logs desplegado |
| 16.2.5 Datos sensibles según su protección | IMPLEMENTADO_EVIDENCIA_LOCAL | |
| 16.3.1 Todas las autenticaciones | IMPLEMENTADO_EVIDENCIA_LOCAL | |
| 16.3.2 Autorizaciones fallidas | IMPLEMENTADO_EVIDENCIA_LOCAL | Nuevo `security_refusal`; L3 (todas las decisiones) no |
| 16.3.3 Eventos de seguridad e intentos de saltar controles | PARCIAL | CSRF, CORS y límites quedan en log y métricas; no hay una lista documentada de eventos de negocio |
| 16.3.4 Errores inesperados y fallos de controles | IMPLEMENTADO_EVIDENCIA_LOCAL | |
| 16.4.1 Codificación contra inyección | PARCIAL | El formato texto no escapa saltos de línea de mensajes ajenos a esta lista; JSON sí |
| 16.4.2 Protección frente a lectura y cambio | PARCIAL | `audit_log` solo inserción; el log del servicio depende de los permisos del host |
| 16.4.3 Envío a un sistema separado | BRECHA (configurable) | Existe el reenvío (P2.4) pero está apagado en el VPS |
| 16.5.1 Mensaje genérico ante errores | IMPLEMENTADO_EVIDENCIA_LOCAL | |
| 16.5.2 Degradación controlada | IMPLEMENTADO_EVIDENCIA_LOCAL | |
| 16.5.3 Fallar de forma segura | IMPLEMENTADO_EVIDENCIA_LOCAL | |
| 16.5.4 Manejador de último recurso (L3) | PARCIAL | El de Spring/Tomcat; las tareas programadas capturan sus errores una a una |
