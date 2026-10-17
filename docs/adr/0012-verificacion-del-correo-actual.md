# ADR 0012: verificación del correo actual

Fecha: 2026-10-16. Estado: implementada y validada localmente en REC-02.

`email_verified` solo es true cuando existe fecha de prueba y su versión coincide con la
versión del correo actual. Cambiar la dirección incrementa esa versión y elimina la prueba,
incluso si posteriormente se vuelve al mismo texto. Altas y aprovisionamiento no aportan
evidencia de posesión. Un setter central impide conservar accidentalmente la prueba.

El usuario autenticado solicita/reenvía un código de ocho dígitos mediante POST. El propósito
EMAIL_VERIFY se separa de MFA, con HMAC ligado al identificador, versión de correo, epoch,
expiración absoluta de diez minutos, cinco intentos y consumo bajo bloqueo de usuario/registro.
Un código incorrecto confirma el contador aunque la respuesta HTTP sea 400. El reenvío cancela
el anterior; hay treinta segundos de espera y cinco solicitudes por hora persistidas por usuario,
sin reiniciar el cupo al cambiar correo. La outbox cifrada de REC-01 revalida estos vínculos.

Confirmar exige la sesión bearer del propietario; un administrador no puede confirmar por él.
Solicitud y cambio de dirección requieren autenticación humana de los últimos cinco minutos,
comprobada en el grant persistido, nunca mediante iat renovado o un claim aportado por el cliente.
El portal permite volver a autenticarse con prompt=login y max_age=0. Este contrato no sustituye
el futuro step-up por acción de MFA-03.

El propietario puede cambiar su correo y un superadmin puede hacerlo por la ruta administrativa,
ambos con autenticación reciente. Se cancelan retos pendientes y se revocan credenciales/sesiones
mediante el servicio común; el nuevo correo empieza sin verificar. El aprovisionamiento básico
puede crear direcciones sin verificar y conservar las existentes; no puede cambiarlas por otra
ruta para eludir esta condición. Se conservan sus demás capacidades.

El portal muestra estado y fecha, solicita/reenvía y confirma mediante formulario POST, sin
secretos en URL ni persistencia local. Cambiar la dirección propia termina su sesión local.
UserInfo/introspección consultan la evidencia vigente; ID Tokens y JWT ya emitidos son snapshots
y conservan sus límites de revocación anteriores. No se impone verificación como requisito de
login ni se añade recuperación de contraseña en este incremento.

Se prueban ámbito/propósito, dirección y versión, caducidad, consumo/reenvío/cambio concurrentes,
cuotas, autenticación reciente, permisos, revocación y propagación de claims con OPAQUE/JWT.
SMTP de aceptación sigue pendiente de un buzón autorizado.

Referencias: [OIDC Standard Claims](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims)
y [OWASP Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#changing-a-users-registered-email-address).
