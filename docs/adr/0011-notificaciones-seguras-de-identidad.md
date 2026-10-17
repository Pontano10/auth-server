# ADR 0011: notificaciones seguras de identidad

Fecha: 2026-10-16. Estado: aceptado para REC-01, implementación y aceptación local completadas.

## Decisión

El correo MFA y los avisos administrativos de bloqueo se encolan en la outbox existente.
La escritura de estado y evento es atómica; SMTP ocurre después del commit y fuera de SQL.
Los resultados negativos de SendMail se interpretan explícitamente: 4xx/red permiten
reintentos acotados; 5xx y validación inválida son terminales. Una aceptación SMTP no se
convierte en fallo por errores de cleanup. Nunca se registran respuestas o excepciones SMTP.

La notificación tiene identidad estable, propósito y expiración absoluta. El correo pendiente
se cifra con AES-256-GCM, nonce aleatorio y AAD ligada al evento. Se reutiliza la clave externa
existente con separación de contexto respecto a claves de firma. El payload se borra al
terminar, también ante supresión o fallo terminal. SMTP es al menos una vez: un fallo tras
aceptación puede repetir el mensaje; una cabecera estable permite correlación, no garantiza
deduplicación del proveedor ni del buzón.

El reto MFA de correo conserva sus tres minutos y cinco intentos. Se persisten únicamente
su identificador, HMAC ligado a propósito/identificador, propietario, dirección resumida,
versión de seguridad, expiración y consumo/cancelación. La sesión conserva el identificador,
no el OTP. El consumo se serializa en base de datos. Antes de cada handoff a SMTP se consulta
otra vez estado, expiración, usuario, dirección y versión. No se regenera el código en un
reintento. Reenvío y limpieza de sesión cancelan la notificación pendiente.

El punto de corte es la comprobación previa al handoff: no se puede retirar un correo que
SMTP ya haya aceptado ni controlar cuándo lo entrega al buzón. No se mantiene una transacción
SQL abierta durante la red. La caducidad y el consumo vuelven a comprobarse al verificar el OTP.

## Alcance y aceptación

REC-01 no habilita recuperación de contraseña, verificación de correo, passkeys ni SMTP real
de aceptación. Esos flujos mantienen sus tareas propias. Se mantienen OIDC, grants offline,
formatos OPAQUE/JWT y Back-Channel Logout. El worker pasa a configuración genérica de outbox.

Se prueban rollback, cifrado/manipulación/intercambio de eventos, borrado terminal, caducidad,
consumo y concurrencia, sustitución, cancelación, dirección/epoch, 4xx/5xx, aceptación con
cleanup fallido y ausencia de bloqueos SQL durante SMTP. Se repite MariaDB con esquema canónico.
La entrega SMTP real queda pendiente de un buzón de pruebas autorizado.

Referencias: [OWASP sobre credenciales de recuperación](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
y [almacenamiento criptográfico](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html).
