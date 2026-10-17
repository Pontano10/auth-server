# Notificaciones de identidad

REC-01 integra el correo MFA y los avisos de bloqueo de contraseña/MFA con la outbox.
El [ADR 0011](adr/0011-notificaciones-seguras-de-identidad.md) fija el contrato.

## Configuración

```yaml
identity:
  outbox:
    worker-enabled: true
    max-attempts: 5
    retry-seconds: 30
    poll-millis: 1000
```

Este worker sirve también a Back-Channel Logout. Los límites admitidos son 1–10 intentos
y 1–3600 segundos de espera inicial, con backoff exponencial limitado a una hora.
`worker-enabled: false` pausa ambos entregadores. No renueva la vigencia de los retos.
La política HTTPS de logout permanece en `oidc.backchannel.destinations`.

Se mantiene la configuración `sendmail.smtp` de `application.yml`: TLS obligatorio,
comprobación del nombre del servidor, debug desactivado y timeouts positivos. El cliente
puede sustituirse mediante el punto de extensión `EmailClient` de SendMail. Su implementación
debe devolver aceptación/fallo con fidelidad, respetar timeouts y evitar registrar contenido.
No activar depuración de protocolo SMTP para mensajes de identidad.

La clave `AUTH_KEY_ENCRYPTION_KEY`, externa a la base, protege los mensajes pendientes con
AES-256-GCM. Los contextos autenticados separan notificaciones, eventos y claves de firma.
`AUTH_AUDIT_PEPPER` protege los digests HMAC de OTP y destinatario, con dominio propio.
Cambiar estas claves requiere el procedimiento operativo de OPS-03: las entregas pendientes
deben poder descifrarse con su clave original. No se implementa aquí un keyring de rotación.

## Comportamiento

La respuesta al solicitar MFA confirma que se ha creado y encolado el reto, sin esperar a SMTP.
La sesión conserva un identificador; el OTP de seis dígitos queda cifrado exclusivamente en
el payload pendiente y resumido con HMAC en `identity_notification`. La vigencia es de tres
minutos desde la solicitud, con cinco intentos persistentes y consumo atómico de un uso.
La espera entre reenvíos sigue siendo de treinta segundos. Un reenvío cancela el reto anterior.

Antes de cada envío se consulta expiración, consumo, cancelación, usuario habilitado, dirección
actual y versión de seguridad. Si han cambiado, la entrega termina en `SUPPRESSED`, sin SMTP.
La limpieza de MFA cancela expresamente. En el servidor servlet, los eventos de retirada o
sustitución del atributo también cubren reinicio de flujo, cancelación e invalidación de sesión.
Un fallo de base durante esa cancelación deja señal ERROR y no se presenta como éxito; el
envío sigue protegido por comprobación de estado/versión y expiración absoluta.

Los avisos de bloqueo se deduplican por usuario, cliente, clase de bloqueo y comienzo de su
ventana. Caducan tras una hora. El destinatario es el contacto vigente de la política; si se
retira, cambia o se elimina el cliente, la entrega pendiente se suprime. Una política sin un
buzón único válido no encola correo. No se aceptan listas, grupos ni cabeceras inyectadas.

Una aceptación SMTP termina en `DELIVERED`, incluso si el cierre de recursos informa un error.
Un 5xx termina en `DEAD`; fallos de red, ausencia de resultado y otros estados negativos permiten
reintentos limitados. Un error de validación es terminal. Las respuestas y causas originales
del proveedor no se guardan ni registran. La cabecera estable `X-Identity-Event` permite
correlacionar intentos. No fuerza deduplicación SMTP: una caída después de aceptar el mensaje
puede producir duplicados. La garantía es al menos una vez.

Al terminar en `DELIVERED`, `SUPPRESSED` o `DEAD` se vacía el payload sensible, conservando
estado y códigos de diagnóstico. Es borrado lógico; backups y logs de la base requieren la
política de retención de OPS-01/OPS-04. No se descifran mensajes desde una API administrativa.

La última comprobación ocurre antes del handoff. Si el reto se consume o caduca mientras SMTP
ya procesa el mensaje, no se puede retirar ese correo. La verificación del OTP aplica igualmente
su expiración y consumo vigentes. Ninguna espera SMTP mantiene transacciones o bloqueos SQL.
Las leases evitan reclamaciones simultáneas ordinarias, pero no equivalen a una aceptación HA
ni garantizan una sola entrega ante pausas arbitrarias del proceso o un transporte sin límites.

## Comprobación operativa

```sql
SELECT event_type, status, COUNT(*) AS total
FROM identity_outbox
GROUP BY event_type, status;

SELECT id, attempts, available_at, completed_at, last_error
FROM identity_outbox
WHERE event_type = 'IDENTITY_MAIL' AND status IN ('PENDING', 'DEAD')
ORDER BY available_at;
```

`DEAD` conserva auditoría `OUTBOX_DEAD` y ERROR con identificador/tipo/código; el alertado externo
sigue en OPS-01/OPS-04. Una supresión esperada por consumo o caducidad se observa en su estado.
REC-02 añade [verificación del correo vigente](EMAIL_VERIFICATION.md), con propósito propio, versión, fecha, cupos persistentes y prueba consumida. REC-03 añade [recuperación de contraseña](PASSWORD_RECOVERY.md), con intención cifrada, límites persistentes, prueba de un uso y aviso sin contraseña. Mantiene sus contratos de propósito
y revocación propios. Esta entrega usa correo simulado; SMTP real sigue pendiente de un buzón
de pruebas controlado y autorizado. No prueba entrega al buzón, reputación ni configuración DNS.

REC-04 incorpora [recuperación de factores](FACTOR_RECOVERY.md). Los respaldos no se intercambian
con credenciales de contraseña ni OTP. Sustituir el correo utilizado como factor requiere MFA
reciente del titular o doble aprobación administrativa; la nueva dirección no hereda prueba.
Los avisos al correo anterior verificado por reposición del factor mantienen expresamente ese
destino durante una hora y no son credenciales. Los demás retos mantienen su versión y propósito.

REC-05 completa la [experiencia y aceptación local de recuperación](RECOVERY_UX.md): errores y foco,
limpieza de secretos, respuestas perdidas y matriz de pruebas. SMTP real y las condiciones del
despliegue conservan su aceptación separada. La recencia usa prueba humana persistida;
`reauthentication_required` es un error de producto y no una ampliación de los grants OIDC.
