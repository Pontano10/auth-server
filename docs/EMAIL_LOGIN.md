# Entrar con un código por correo

Alternativa al formulario de contraseña (P2.6). Apagada por defecto. Un superadministrador la activa o desactiva en el portal (Seguridad global, «Entrar con un código por correo»; pide la confirmación reforzada como el resto de la política global). El valor vive en `oidc_global_security_policy.email_login_enabled` (migración `2026-11-08_email_login.sql`). Diseño y decisiones en [plan/SIN_CONTRASENA_CORREO.md](plan/SIN_CONTRASENA_CORREO.md).

## Cómo funciona

1. En la pantalla de login aparece «Entrar con un código por correo». La persona escribe su usuario o su correo.
2. `POST /login/email/request` responde siempre `{"sent":true}`, exista o no la cuenta, sea o no apta. Si es apta, se envía un código de 8 dígitos (plantilla y marca de la aplicación de origen, como el resto de códigos).
3. `POST /login/email/verify` con el código. Si es correcto, se crea la sesión y se continúa en `/authorize`.

## Reglas

- El código caduca a los 10 minutos, vale una sola vez y admite 5 intentos; los fallos cuentan en el contador global de fallos de segundo factor.
- Un nuevo envío en la misma pantalla espera 30 s (se ignora sin avisar). Límites por IP: 10 envíos y 30 verificaciones por minuto.
- Solo cuentas activas con correo verificado. Nunca para administradores (rol global `admin` o `superadmin`, o administrador de alguna aplicación).
- Es un factor único y débil: la evidencia de autenticación lleva `amr` = `otp` y nunca `mfa`. Si la política exige MFA, se sigue pidiendo el segundo factor; si ese segundo factor sería el mismo buzón, la opción no se ofrece a esa cuenta.
- Las operaciones sensibles siguen pidiendo la contraseña, porque esta sesión no lleva `pwd`.
- Auditoría: `EMAIL_LOGIN`.

## Límites conocidos

- Los tiempos de respuesta de «enviar» pueden diferir entre una cuenta existente y una inexistente. Los límites por IP acotan el sondeo.
- El interruptor global es el maestro. Debajo, un superadministrador puede **apagarlo** para una aplicación o para un cliente (Seguridad global › «Por aplicación o cliente», o `GET/PUT/DELETE /admin/superadmin/email-login/overrides`, con confirmación reforzada y auditoría). El valor del cliente prevalece sobre el de su aplicación, y sin excepción el login sigue encendido. Un ámbito nunca puede encenderlo si el global está apagado. Las excepciones viven en `oidc_email_login_override` (migración `2026-11-09_email_login_scopes.sql`) y no viajan en la exportación de configuración.
- La pantalla de login pregunta `GET /login/email/status?transaction_id=…` y solo muestra el botón si ese cliente puede usarlo; sin transacción de login responde que no.
- Si el portal no responde, el interruptor se puede cambiar también con `PUT /admin/superadmin/security-policy` (campo `emailLoginEnabled`).

## Copia de configuración

Los interruptores por aplicación o cliente viajan en la copia completa de configuración (sección `emailLogin`: `scope` `app` o `client`, `code` y `enabled`), nunca en la exportación de una sola aplicación ni el interruptor global. Al importar se aplican después de las aplicaciones y los clientes (el destino debe existir; si no, el análisis previo lo rechaza), con la acción `ACCESO_CORREO` (`CREAR`, `ACTUALIZAR` o `SIN_CAMBIOS`) y la misma auditoría que desde el portal. No se borra ningún interruptor existente.
