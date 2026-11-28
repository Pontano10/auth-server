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
- Es un factor único y débil: la evidencia de autenticación lleva `amr` = `otp` y nunca `mfa`. Si la política exige MFA, se sigue pidiendo el segundo factor. Antes de enviar y al verificar se comprueba que haya suficientes métodos distintos del correo, inscritos y aceptados, para completar todos los factores obligatorios y el mínimo personal. El correo usado para entrar no aparece ni se acepta de nuevo como factor adicional; tampoco activa un step-up por riesgo o `acr_values` si no hay otro método disponible. Véase [MFA.md](MFA.md) (P2.25-A en rama, pendiente de CI e integración).
- Las operaciones sensibles siguen pidiendo la contraseña, porque esta sesión no lleva `pwd`.
- Auditoría: `EMAIL_LOGIN`.

## Límites conocidos

- Los tiempos de respuesta de «enviar» pueden diferir entre una cuenta existente y una inexistente. Los límites por IP acotan el sondeo.
- El interruptor global da el valor por defecto. Dónde se ofrece se decide en **Métodos de inicio** ([METODOS_DE_INICIO.md](METODOS_DE_INICIO.md)): global, aplicación o cliente, con herencia cliente > aplicación > global. Desde el 27-11-2026 una aplicación o un cliente también pueden **encenderlo** con el global apagado (antes solo apagarlo). Los valores siguen guardándose en `oidc_global_security_policy.email_login_enabled` y `oidc_email_login_override` (migración `2026-11-09_email_login_scopes.sql`), y `GET/PUT/DELETE /admin/superadmin/email-login/overrides` sigue funcionando. Las excepciones no viajan en la exportación de una sola aplicación.
- La pantalla de login pregunta `GET /login/email/status?transaction_id=…` y solo muestra el botón si ese cliente puede usarlo; sin transacción de login responde que no.
- Si el portal no responde, el interruptor se puede cambiar también con `PUT /admin/superadmin/security-policy` (campo `emailLoginEnabled`).

## El código por correo como segundo paso

Aparte del inicio por correo, el código por correo es el segundo factor por defecto de quien no tiene otro (sin método fijado, el servidor envía un código al buzón). ASVS V6.3.6 (L3) pide que el correo no sea un factor, así que hay un interruptor propio:

- **Dónde:** es un método más de la política de MFA ([MFA.md](MFA.md)): Seguridad › MFA (global), y la vista MFA de cada aplicación y cliente (`EMAIL_CODE` en `/admin/superadmin/mfa-policy`). Encendido por defecto: nada cambia hasta que se apague. Siguen funcionando `emailMfaEnabled` en `PUT /admin/superadmin/security-policy` y la API de excepciones.
- **Por aplicación o cliente:** desde la vista MFA de cada ámbito o con `GET/PUT/DELETE /admin/superadmin/email-mfa/overrides` (superadministrador, confirmación reforzada, auditoría `EMAIL_MFA_SCOPE_SET`/`EMAIL_MFA_SCOPE_CLEARED`). Se resuelve **cliente > aplicación > global**: a diferencia del inicio por correo, una excepción puede encenderlo aunque el global esté apagado. Viven en `oidc_email_mfa_override`.
- **Apagado:** quien tenga otro método aceptado (TOTP, passkey…) usa ese. Quien no tenga ninguno no puede terminar el segundo paso: la pantalla de MFA le explica que configure una app autenticadora o una llave de acceso en su cuenta y vuelva a entrar (ES/EN). Por eso conviene que las personas registren su factor **antes** de apagarlo. El step-up por riesgo nunca bloquea: si no hay otro factor, no pide nada.
- Para llegar a V6.3.6 en un ámbito hay que apagar **las dos cosas**: el inicio por correo y el correo como segundo paso (o subir el nivel mínimo de MFA a 2 o más).
- En la copia completa de configuración viaja como `emailMfa` (mismo formato que `emailLogin`, acción `CORREO_SEGUNDO_FACTOR`).
- Migración aditiva `2026-11-28_dpop_y_correo_segundo_factor.sql` (`oidc_global_security_policy.email_mfa_enabled`, `true` por defecto, y la tabla de excepciones).

Pruebas: `EmailLoginTest`, `EmailLoginEligibilityTest`, `MfaPolicyServiceTest`, `AdminEmailMfaServiceTest`, `AdminApiIntegrationTest` e `InteractiveFlowCoverageTest`.

## Copia de configuración

Los interruptores por aplicación o cliente viajan en la copia completa de configuración (sección `emailLogin`: `scope` `app` o `client`, `code` y `enabled`), nunca en la exportación de una sola aplicación ni el interruptor global. Al importar se aplican después de las aplicaciones y los clientes (el destino debe existir; si no, el análisis previo lo rechaza), con la acción `ACCESO_CORREO` (`CREAR`, `ACTUALIZAR` o `SIN_CAMBIOS`) y la misma auditoría que desde el portal. No se borra ningún interruptor existente.
