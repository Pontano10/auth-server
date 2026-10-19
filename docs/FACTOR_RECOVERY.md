# Recuperación de factores

REC-04 añade respaldos y reposición de los factores actuales: correo y tarjeta de coordenadas.
El [ADR 0014](adr/0014-recuperacion-de-factores.md) fija el contrato. La aceptación y evidencia
de REC-04 se registran en el [informe de avance](history/PLAN_ACCION_AVANCE_REC04_2026-10-16.md).

MFA-02 añade un procedimiento distinto para cuentas o clientes que exigen WEBAUTHN:
el respaldo solo habilita sustituir llaves y no aprueba MFA ni añade AMR. El registro posterior
exige UV, invalida las llaves anteriores del RP y el lote, revoca sesiones y exige nuevo login.
La [guía WebAuthn](WEBAUTHN.md) describe ese flujo y su configuración. La generación de
respaldos tras WebAuthn requiere una prueba reciente con UV. El reset de tarjeta o correo no
permite rebajar la política WEBAUTHN. El resto de esta guía describe los factores heredados.

## Respaldos del titular

En **Perfil → Recuperación de factores**, vuelve a autenticarte con contraseña y MFA si han
pasado cinco minutos. Confirma que sustituirás el lote y pulsa **Generar nuevos respaldos**.
Guarda los códigos fuera del navegador: se muestran una vez, sin recuperación posterior.
Consultar el estado solo muestra el número vigente y la fecha de emisión.

Cada código contiene id UUID y secreto aleatorio de 128 bits, con HMAC ligado a propósito,
usuario, lote e id. Los digests no son credenciales utilizables. El lote tiene caducidad
absoluta; regenerarlo invalida los códigos y solicitudes administrativas anteriores. Hay
60 segundos de espera entre generaciones. La regeneración de respaldos no revoca sesiones.

En el paso MFA del login, despliega **He perdido el factor: usar un código de respaldo**.
Ya debes haber autenticado la contraseña en la transacción de ese navegador. El correo de
recuperación de contraseña, un OTP o una tarjeta no sustituyen este respaldo. Se consume
atómicamente y el AMR añade `urn:construk:amr:recovery_code` junto a `pwd` y `mfa`.
No acredita resistencia al phishing ni el futuro step-up de MFA-03.

Cinco fallos acumulados bloquean el uso de respaldos durante quince minutos. El contador
persiste por usuario y no cambia al abrir otro navegador/cliente. Un uso válido, una nueva
emisión autorizada o la reposición del factor restablecen ese contador. También se aplican
los límites existentes por origen (30 POST/minuto) y por aplicación. El límite de origen es
local a la instancia; la aceptación multinodo conserva su tarea.

## Reponer un factor con respaldo o factor actual

Después de entrar con contraseña y respaldo, el titular puede reponer su tarjeta desde el
perfil con autenticación reciente con MFA. La nueva tarjeta se muestra una vez; guardarla y
cerrar la vista limpia la sesión local. Se revocan todas las sesiones, códigos y credenciales
anteriores, incluidos grants offline, y se invalidan los respaldos. MFA, contraseña y roles
se conservan. La comprobación final de la nueva tarjeta ocurre en el login posterior.

Para correo, el titular usa **Verificación del correo → Cambiar correo** después de autenticar
contraseña y MFA, incluido respaldo o tarjeta. La dirección nueva queda sin verificar. El
cambio revoca sesiones, retos y respaldos anteriores; los factores no se desactivan. La verificación de
`email_verified` sigue siendo el flujo de propósito propio de REC-02.

Un factor de correo se protege tanto por configuración de identidad como por uso real de OTP
MFA en cualquier cliente. El indicador persistido sobrevive a la limpieza de grants y evita
que un cliente sin MFA permita cambiar después esa dirección usando solo contraseña.

## Recuperación administrativa sin respaldo

Dos identidades superadministradoras distintas, ambas distintas del titular, deben intervenir.
Cada operador necesita contraseña y MFA autenticados en los últimos cinco minutos en el momento
de su intervención. Son comprobaciones
técnicas de identidades y permisos; no demuestran por sí solas dos personas independientes.

1. Verificar la identidad y el canal de entrega por el procedimiento de la organización. Un
   correo recibido, datos públicos, una contraseña temporal o un administrador de aplicación
   no bastan. Registrar una referencia de expediente, sin información personal en el campo.
2. En gestión global de usuarios, solicitar recuperación con esa referencia. Para factor de
   correo, incluir la dirección nueva. Para tarjeta, dejarla vacía. La solicitud fija destino,
   titular, solicitante, épocas y caducidad de quince minutos. Otra solicitud la sustituye.
3. El segundo superadministrador consulta la solicitud y revisa identificador, solicitante,
   referencia, destino y plazo. Aprobar una solicitud distinta de la mostrada se rechaza.
4. La aprobación consume la solicitud una vez y repone el factor. Cambiar épocas, deshabilitar
   al solicitante/titular, retirar el permiso, regenerar respaldos o agotar el plazo impide usar
   la solicitud antigua. El permiso y época del solicitante se comprueban otra vez al aprobar.
5. Entregar la tarjeta al titular por el canal previamente verificado. Para correo se mantiene
   el método MFA y la dirección nueva sin verificar. No se modifica la contraseña ni los roles.

La aplicación conserva referencia, auditoría y decisión, pero no comprueba identidad civil ni
realiza la entrega física. La organización debe disponer de dos operadores habilitados y del
procedimiento externo; crear dos cuentas controladas por una persona no aporta independencia.

## API

Rutas relativas al contexto `/auth-server`. Los endpoints `/admin` requieren bearer vigente
para `GLOBAL_ADMIN`; no usan la sesión web como autorización. Los POST REST consumen JSON.

| Método y ruta | Datos y alcance |
| --- | --- |
| GET `/admin/user/{id}/factor-recovery` | Titular; cantidad vigente y fecha, sin códigos |
| POST `/admin/user/{id}/factor-recovery/codes` | Titular con contraseña/MFA recientes; respuesta de una sola entrega |
| POST `/admin/user/{id}/factor-recovery/coordinate-card` | Titular con contraseña/MFA recientes; repone tarjeta y revoca |
| POST `/mfa/recovery/verify` | Formulario `code`, `_csrf`, `transaction_id`; exige transacción autenticada, CSRF y secretos solo en cuerpo |
| POST `/admin/superadmin/users/{id}/factor-recovery/request` | `evidenceReference`, `replacementEmail` opcional; superadmin con MFA reciente |
| GET `/admin/superadmin/users/{id}/factor-recovery/request` | Superadmin con MFA reciente; datos de revisión sin secretos |
| POST `/admin/superadmin/users/{id}/factor-recovery/approve` | `requestId`; otro superadmin con MFA reciente; devuelve `card`, `emailChanged`, `sessionsRevoked` |

Las respuestas con códigos/tarjeta tienen `Cache-Control: no-store`. No hay lectura posterior,
correo con secretos ni almacenamiento JavaScript. Las vistas borran secretos al cerrarse,
destruirse o cambiar de identidad y descartan respuestas antiguas. Los DTO redactan `toString`.
Una respuesta perdida no se repite usando una solicitud consumida: requiere la recuperación
normal o un procedimiento administrativo nuevo. La tarjeta anterior no se vuelve a mostrar.

## Configuración

| Propiedad `identity.factor-recovery` | Variable | Defecto | Límites |
| --- | --- | --- | --- |
| `enabled` | `IDENTITY_FACTOR_RECOVERY_ENABLED` | true | Desactiva las operaciones REC-04 |
| `code-count` | `IDENTITY_FACTOR_RECOVERY_CODE_COUNT` | 10 | 5–20 |
| `code-lifetime-days` | `IDENTITY_FACTOR_RECOVERY_CODE_LIFETIME_DAYS` | 365 | 1–365 |

El cambio autenticado de correo de REC-02 conserva sus comprobaciones aunque REC-04 esté desactivado.
Límites inválidos impiden arrancar. El TTL queda fijado al emitir el lote y no se amplía al
cambiar configuración. Desactivar no borra datos; reactivar no renueva códigos consumidos o
caducados. El contador y la espera persistidos no dependen del TTL ni del cliente.

## Fronteras y operación

La edición/aprovisionamiento de identidades existentes rechaza cambios de factores; las altas
nuevas conservan su aprovisionamiento inicial. La ruta antigua de tarjeta solo permite el alta
si no existe tarjeta ni factor de correo registrado, comprobado bajo bloqueo. La reposición no
puede reutilizar esa ruta. El contador de versión agotado produce conflicto y no reinicia una
versión antigua. El alta de factores nuevos en identidades existentes conserva su flujo propio
previsto en MFA-02; este incremento no lo simula mediante edición administrativa.

La revocación usa el servicio común, con motivo `FACTOR_RECOVERY`; JWT validados únicamente de
forma local y cachés conservan sus ventanas. Los bloqueos de usuario siguen un orden estable.
Una espera SQL agotada responde `temporarily_unavailable`, con rollback y sin segunda emisión.
Los reintentos deben consultar el estado y no suponer que una respuesta perdida significa fallo.

Los avisos usan outbox cifrada, sin contraseñas, códigos ni tarjetas. Se avisa al correo vigente
verificado al generar respaldos/reponer tarjeta. Al sustituir un factor de correo se avisa a la
dirección anterior verificada: ese aviso de incidente conserva su destino original durante una
hora, aunque cambien dirección o época. No sirve como credencial. La dirección nueva no hereda
verificación ni recibe automáticamente secretos de respaldo. SMTP real mantiene su aceptación.

La suite local y las pruebas no constituyen certificación OpenID, aceptación HA ni verificación
externa de identidad. REC-05 completa la UX y aceptación local de recuperación. MFA-02 integra passkeys y su recuperación limitada; el step-up por acción conserva MFA-03. Se mantiene el esquema canónico de instalación nueva, sin migración de producción.

REC-05 completa la [experiencia y aceptación local de recuperación](RECOVERY_UX.md): errores y foco,
limpieza de secretos, respuestas perdidas y matriz de pruebas. SMTP real y las condiciones del
despliegue conservan su aceptación separada. La recencia usa prueba humana persistida;
`reauthentication_required` es un error de producto y no una ampliación de los grants OIDC.
