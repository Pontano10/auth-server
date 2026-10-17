# Verificación del correo

REC-02 incorpora prueba de posesión del correo vigente sin cambiar los mensajes de OIDC.
El [ADR 0012](adr/0012-verificacion-del-correo-actual.md) fija el contrato. El formulario está
en **Mi perfil** de portal-admin; la ficha administrativa muestra el mismo estado y fecha.

## Uso

1. Entrar en el portal mediante SSO. Cualquier propietario con audiencia administrativa puede
   gestionar su correo; no necesita privilegios de administrador.
2. Solicitar el código. Si han pasado cinco minutos desde la autenticación humana, usar
   **Volver a autenticarme**. El portal solicita `prompt=login&max_age=0`; valida `auth_time`
   respecto al inicio de esa solicitud, permitiendo el tiempo dedicado al login/consentimiento.
   El servidor vuelve a comprobar los cinco minutos al solicitar el código o cambiar el correo.
3. Introducir los ocho dígitos recibidos. El código caduca diez minutos después de su creación,
   admite cinco intentos y se consume una sola vez. Un error HTTP 400 no revierte el contador.
4. Reenviar requiere treinta segundos desde la última solicitud y cancela el código anterior.
   Cada cuenta tiene cinco solicitudes por hora, bajo bloqueo persistente. Cambiar el correo
   no reinicia ese cupo. El reenvío no cancela retos MFA independientes.

Cambiar la dirección propia cierra todas las sesiones y credenciales, elimina la prueba y
cancela retos de correo pendientes. Un superadmin puede cambiar la dirección de otro usuario con autenticación reciente cuando
no se usa como factor; no puede confirmar su prueba de posesión. REC-04 exige MFA reciente
del titular o doble aprobación administrativa para cambiar una dirección utilizada como factor. Una dirección idéntica
no requiere reautenticación ni revoca sesiones. Las altas y el aprovisionamiento crean correos
sin verificar; Basic puede conservarlos, pero cambiar una dirección existente exige la API de
identidad con autenticación humana reciente. Se permite retirar una dirección mediante la API;
el portal exige una nueva dirección válida al editar el perfil propio.

## API

Todos los endpoints siguientes están bajo `/admin/user/{userId}`, exigen bearer para la audiencia
administrativa y propiedad del `sub`. No aceptan una cookie SSO como sustituto del bearer.

| Método y sufijo | Efecto |
| --- | --- |
| GET `/email-verification` | Dirección, `verified`, `verifiedAt`, `emailVersion`; sin recuperar secretos o retos anteriores |
| POST `/email-verification/request` | Solicitar/reenviar; devuelve `challengeId` y `expiresAt` |
| POST `/email-verification/confirm` | JSON con `challengeId` y `code`; 204 si consume, 400 si falla |
| PUT `/email` | JSON con `email`; devuelve `currentSessionRevoked` para limpiar el portal |

La ruta administrativa existente `PUT /admin/users/{userId}` centraliza el cambio en el mismo
servicio. No existe un campo editable que permita establecer `emailVerified`.
Estado y perfil muestran la fecha únicamente cuando la prueba corresponde a la versión actual.

La recencia se comprueba con el grant persistido, su método `pwd` y su sesión OP activa.
`iat`, un refresh recién emitido, un código sin evidencia web o una concesión offline no
sustituyen esa prueba. No es aún el futuro step-up específico por acción de MFA-03.

## Persistencia y entrega

El esquema canónico para instalaciones nuevas contiene versión, fecha y versión probada del
correo, y cupos de solicitud. El setter de dirección elimina la prueba incluso al cambiar a
otra dirección y volver al texto original. Se comparte la construcción del perfil entre los
servicios administrativos para evitar divergencias.

`EMAIL_VERIFY` usa HMAC ligado al propósito e identificador y metadata de usuario, versión,
epoch y destinatario. Comparte el consumidor de credenciales y el sobre cifrado de REC-01;
MFA conserva su propósito y plazo propios. El contenido solo queda en claro al crear o entregar
el mensaje. La outbox cifra el payload y revalida su elegibilidad antes de cada handoff SMTP.
La aceptación de un envío no verifica el correo: solo lo hace la confirmación válida.

La auditoría registra solicitud, rechazo de confirmación, prueba aceptada y cambio por su
identificador de usuario, sin dirección, código ni payload. El navegador conserva el identificador
del reto solo en memoria del componente y borra el código después de cada intento.

## OIDC y límites

Con scope `email`, UserInfo e introspección publican el estado vigente de la prueba, con
OPAQUE y JWT. Sin ese scope no se divulgan estos claims. Los ID Tokens siguen siendo JWT
firmados y los access tokens mantienen selección cliente → aplicación → global. Ningún endpoint
propio de verificación se anuncia como parte del protocolo OIDC.

Un JWT validado solo localmente mantiene su ventana hasta expirar; la revocación inmediata
requiere introspección y su política de caché. Tampoco se puede retirar un correo que SMTP ya
haya aceptado. Su código puede resultar inválido al llegar al buzón por consumo, reenvío,
caducidad o cambio de identidad. No se exige correo verificado para iniciar sesión ni se
incluye en este flujo la recuperación de contraseña: REC-03 la ofrece separadamente según su [guía](PASSWORD_RECOVERY.md).

La entrega SMTP de aceptación requiere un buzón de pruebas autorizado y conserva su tarea
operativa. Las pruebas locales simulan el transporte; el resultado de Chromium contra servidor
real comprueba solicitud, rechazo de código y reautenticación, no recepción en un buzón.

REC-04 incorpora [recuperación de factores](FACTOR_RECOVERY.md). Los respaldos no se intercambian
con credenciales de contraseña ni OTP. Sustituir el correo utilizado como factor requiere MFA
reciente del titular o doble aprobación administrativa; la nueva dirección no hereda prueba.
Los avisos al correo anterior verificado por reposición del factor mantienen expresamente ese
destino durante una hora y no son credenciales. Los demás retos mantienen su versión y propósito.

REC-05 completa la [experiencia y aceptación local de recuperación](RECOVERY_UX.md): errores y foco,
limpieza de secretos, respuestas perdidas y matriz de pruebas. SMTP real y las condiciones del
despliegue conservan su aceptación separada. La recencia usa prueba humana persistida;
`reauthentication_required` es un error de producto y no una ampliación de los grants OIDC.
