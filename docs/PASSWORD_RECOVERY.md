# Recuperación de contraseña

REC-03 añade recuperación de la contraseña global con el correo vigente verificado en REC-02.
El [ADR 0013](adr/0013-recuperacion-segura-de-contrasena.md) fija el contrato de seguridad.
No se cambia el protocolo OIDC ni se elige la política mediante un cliente o una aplicación.

## Flujo de usuario

Desde el login de la aplicación, **He olvidado mi contraseña** abre `recover.html` y conserva
solo la referencia a una transacción de autorización de ese navegador. También se puede abrir
la página directamente; al terminar habrá que iniciar el acceso desde la aplicación.

1. Introducir el nombre de usuario. La respuesta es siempre genérica para nombres válidos,
   independientemente de existencia, habilitación, verificación del correo, cuota o entrega SMTP.
2. Si procede, llegará al correo ya verificado una credencial con formato `identificador.secreto`
   (asunto «Recuperación de contraseña de construk.es», que nunca contiene la credencial) y un
   botón «Recuperar contraseña». El botón abre `<issuer>/recover.html#credential=…`: el secreto va
   en el fragmento, que el navegador no envía al servidor ni a proxies, y `recover.js` solo rellena
   el campo y borra el fragmento del historial. Abrir el enlace no envía ni consume nada (las vistas
   previas y los antivirus no lo gastan); la persona confirma con «Restablecer contraseña». La
   caducidad, el límite de intentos y el uso único son los de siempre. También puede copiarse a
   mano. El enlace se construye con el issuer configurado, nunca con `Host`, `redirect_uri` o
   `return_url` aportados por el solicitante. El correo lleva parte de texto plano con el mismo
   contenido.
3. Escribir la contraseña nueva dos veces. La política global y el historial se comprueban en el
   servidor. Una política de aplicación más débil no rebaja esta operación global.
4. Tras confirmar, iniciar sesión normalmente con la contraseña nueva y los factores habituales.
   No hay login automático. Se conservan MFA, tarjetas, roles, correo, prueba y consentimientos.

Una cuenta deshabilitada o sin correo vigente verificado no recibe credenciales. La solicitud no
cambia ni bloquea la cuenta. El acceso al buzón no retira ni sustituye factores MFA: su recuperación
está disponible separadamente en [REC-04](FACTOR_RECOVERY.md). Si faltan esas evidencias, debe usarse el procedimiento
administrativo por un canal conocido, sin convertir este formulario en una alternativa más débil.

## Contrato público

| Método y ruta relativa al contexto | Datos | Respuesta |
| --- | --- | --- |
| GET `/recover.html` | Referencia de transacción opcional, sin secretos | Página con formularios y marca del despliegue |
| GET `/password/recovery/policy` | Ninguna identidad | Política global pública, también aplicada al confirmar |
| POST `/password/recovery/request` | Formulario `username`, `_csrf`, `transaction_id` opcional | Redirección genérica `/recover.html?requested` |
| POST `/password/recovery/confirm` | Formulario `credential`, `newPwd`, `confirmPwd`, `_csrf`, transacción opcional | Redirección a éxito, credencial inválida o política |

Los POST requieren CSRF y `application/x-www-form-urlencoded`. No se admiten parámetros en query
para esas operaciones; las contraseñas y credenciales viajan en el cuerpo. El único destino de
retorno es el login de una transacción existente, validada contra la sesión HTTP. Las referencias
inventadas y los destinos de retorno arbitrarios no seleccionan clientes ni URLs.

El formulario borra sus campos sensibles al mostrar la página, incluso al volver desde el
historial. No usa localStorage ni sessionStorage. La credencial y las contraseñas no aparecen en
la URL de respuesta. La CSP, los encabezados sin caché y la marca reutilizan el contrato existente.

## Entrega y abuso

La petición pública no consulta cuentas. Encola una intención cifrada; el worker la resuelve y
aplica bajo bloqueo del usuario los límites persistentes de correo. Hay un máximo de 20 solicitudes
y 30 confirmaciones por minuto y dirección de conexión, sin confiar en X-Forwarded-For. El límite
de origen es local y acotado en memoria; un despliegue multinodo requiere el control compartido de
la infraestructura previsto en el plan. No se afirma igualdad exacta de latencia de red.

La intención fija solicitud y expiración dentro de AES-GCM. Ni los reintentos del worker ni subir
el TTL después de encolarla amplían esa vida. Su id deduplica la emisión tras una caída entre el
commit y la confirmación de entrega. Las intenciones anteriores a la prueba de correo actual o al
último cambio de contraseña/época se suprimen. La época conserva su fecha independiente del valor
que fuerza la caducidad de una contraseña temporal, cubriendo también los resets administrativos.

El correo contiene un secreto aleatorio de 256 bits. La base conserva HMAC ligado a propósito/id,
versión de correo, destinatario, epoch y plazo; su contenido pendiente está cifrado y se borra al
terminar. `PASSWORD_RESET` no se intercambia con MFA ni con `EMAIL_VERIFY`. Cada intento de SMTP
revalida elegibilidad. Un reenvío cancela el secreto anterior; las cuotas persisten aunque cambie
el correo. Aceptar un envío SMTP no modifica la contraseña.

## Configuración

| Propiedad `identity.recovery` | Variable | Defecto | Límites |
| --- | --- | --- | --- |
| `enabled` | `IDENTITY_RECOVERY_ENABLED` | true | Interruptor global |
| `token-lifetime-seconds` | `IDENTITY_RECOVERY_TOKEN_LIFETIME_SECONDS` | 900 | 300–1.800 |
| `resend-seconds` | `IDENTITY_RECOVERY_RESEND_SECONDS` | 60 | 30–3.600 |
| `requests-per-hour` | `IDENTITY_RECOVERY_REQUESTS_PER_HOUR` | 5 | 1–10 |

Un límite inseguro impide arrancar. El TTL se fija para cada intención al solicitarla; los cambios
no renuevan intenciones ni credenciales. Desactivar impide emisión y confirmación y suprime el
correo de reset pendiente; no cambia contraseña ni epoch. Reactivar no renueva ni prolonga pruebas
anteriores: una prueba aún no consumida solo sería usable dentro de su plazo y vínculos originales.
Los reintentos de transporte se configuran en `identity.outbox`, como en REC-01.

## Confirmación, historial y revocación

Consumo, política, historial, hash, auditoría y revocación se confirman juntos. El lector de retos
refresca el estado bajo bloqueo: una lectura anterior no puede perder intentos ni aceptar una
credencial cancelada mientras esperaba. Se comparte con MFA y verificación de correo. Un secreto
incorrecto confirma su contador y se cancela al quinto intento. Un fallo de política con prueba
correcta revierte el consumo para permitir corregir la contraseña antes de la caducidad.

Se rechaza la contraseña actual incluso sin historial o con historial deshabilitado. Se completa
el historial inicial ausente una sola vez y se registra la sustitución; los empates de fecha se
ordenan por id. Configurar tamaño cero ya no construye una página SQL inválida. Este servicio
compartido mejora también el cambio de contraseña autenticado.

El éxito revoca todas las sesiones OP, grants, familias, access/refresh y códigos del usuario,
incluidas concesiones offline, con motivo `PASSWORD_RECOVERY`. Marca todos sus accesos previos
como potencialmente comprometidos, cancela retos de correo pendientes y limpia solo los intentos
y bloqueos de contraseña; conserva los de MFA. Las identidades ajenas no se revocan. Si el navegador
estaba autenticado como ese usuario, pierde su evidencia; otro usuario del navegador se conserva.

Se encola un aviso `PASSWORD_CHANGED` sin contraseña ni credencial. Continúa siendo elegible
tras un cambio posterior de epoch para no ocultar el incidente, siempre que siga vigente la prueba
del mismo correo. Auditoría registra solicitud, rechazo, éxito y revocación por id, sin secretos.

## Límites de aceptación

El transporte se prueba con SMTP simulado. Chromium consume el mensaje de un fichero privado del
fixture, fuera del directorio HTTP; no existe ese receptor en producción. El buzón SMTP real y el
despliegue conservan su aceptación operativa. Como antes, un JWT validado solo localmente conserva
su ventana hasta expirar y una caché positiva de introspección añade la suya.

No se certifica ausencia de defectos ni cumplimiento de todos los perfiles OIDC. Esta recuperación
no resuelve por sí sola la pérdida o compromiso de factores y canales; MFA-01/02/03
conservan sus tareas. La ejecución local de Basic/Config tampoco constituye certificación OpenID.

REC-04 incorpora [recuperación de factores](FACTOR_RECOVERY.md). Los respaldos no se intercambian
con credenciales de contraseña ni OTP. Sustituir el correo utilizado como factor requiere MFA
reciente del titular o doble aprobación administrativa; la nueva dirección no hereda prueba.
Los avisos al correo anterior verificado por reposición del factor mantienen expresamente ese
destino durante una hora y no son credenciales. Los demás retos mantienen su versión y propósito.

REC-05 completa la [experiencia y aceptación local de recuperación](RECOVERY_UX.md): errores y foco,
limpieza de secretos, respuestas perdidas y matriz de pruebas. SMTP real y las condiciones del
despliegue conservan su aceptación separada. La recencia usa prueba humana persistida;
`reauthentication_required` es un error de producto y no una ampliación de los grants OIDC.
