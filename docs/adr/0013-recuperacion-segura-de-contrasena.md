# ADR 0013: recuperación segura de contraseña

Fecha: 2026-10-16. Estado: implementada y validada localmente en REC-03.

La recuperación cambia una credencial de identidad global, sin escoger una política débil mediante
un client_id. Solo se entrega a un usuario habilitado con correo vigente verificado. No constituye
recuperación de factores ni prueba de identidad civil. Las cuentas deshabilitadas mantienen su
bloqueo. MFA, su método, tarjetas y bloqueos MFA permanecen intactos.

La solicitud pública usa POST con CSRF y nombre de usuario; siempre ofrece la misma redirección y
mensaje genérico. No consulta cuentas en la petición: encola una intención cifrada de vida acotada,
resuelta por el worker. Evita trabajo síncrono dependiente de existencia/estado y no promete que las
latencias de red sean idénticas. Hay límite por IP de conexión, sin confiar en X-Forwarded-For,
y límites persistentes por usuario de reenvío y solicitudes por hora. El worker aplica estos últimos
bajo bloqueo; las cuotas no se reinician con el correo. La limitación de origen es local a la
instancia y requiere el control compartido previsto para despliegues multinodo.

La intención y el correo usan la outbox transaccional de REC-01 y AES-GCM con contextos distintos.
El identificador de intención sirve de idempotencia de emisión; la caducidad empieza en la solicitud,
no en un reintento. La intención fija su caducidad al encolarse; un cambio posterior de TTL no la amplía. Solicitudes anteriores al último cambio de contraseña/época de seguridad o a la verificación vigente se suprimen. Los payloads se borran al terminar. Propósito PASSWORD_RESET, secreto aleatorio
256 bits, digest ligado al id/propósito, usuario, versión del correo, destinatario y epoch. Se copia
el identificador.secreto del correo al formulario: no hay secreto en URL, enlaces derivados de Host,
historial ni almacenamiento JavaScript. No se manda correo a direcciones recién cambiadas sin prueba.

La confirmación requiere el secreto y dos copias de la nueva contraseña; no requiere login ni
consume o sustituye MFA. Consumo, política global, historial, hash, fecha, auditoría y revocación se
confirman en una transacción bajo bloqueo de usuario y reto. La lectura del reto se refresca bajo bloqueo: una entidad leída antes de esperar por el usuario no conserva contadores o cancelaciones obsoletos. Este lector se comparte con MFA y verificación de correo. Un secreto incorrecto confirma su
contador aunque la respuesta sea de error. Un fallo de política no consume el secreto correcto ni
cambia credenciales. Se rechaza también la contraseña actual aunque no esté en el historial.

El reset válido identifica todas las sesiones del usuario como potencialmente comprometidas y
las revoca con motivo PASSWORD_RECOVERY, incluidos grants offline y códigos de autorización.
Cancela retos pendientes y limpia únicamente intentos/bloqueos de contraseña, no los de MFA.
Se encola un aviso sin contraseña para el correo verificado. La época conserva además su fecha de cambio, independiente del sentinel de antigüedad de contraseñas temporales, para cancelar intenciones previas también en reseteos administrativos. No inicia sesión automáticamente;
el usuario vuelve al login normal y completa sus factores. No se modifica ninguna identidad ajena.
La sesión HTTP del propio usuario, si estaba autenticada, pierde su evidencia; otras identidades
en ese navegador no se revocan como efecto lateral.

La página reutiliza marca, contexto del despliegue, CSP y CSRF. Puede volver al login de una
transacción existente en ese navegador, sin aceptar redirect_uri ni return_url arbitrarios.
SMTP de aceptación, recuperación de factores, UX ampliada y operación mantienen sus tareas.

Referencia: [OWASP Forgot Password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html).
