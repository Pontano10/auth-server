# ADR 0001: sesiones, concesiones y revocación

Fecha: 2026-10-15. Estado: aceptado como dirección de arquitectura; implementación incremental.

La persistencia posterior de SES-02 se concreta en el [ADR 0002](0002-persistencia-sesiones-concesiones.md). Las descripciones del primer incremento que siguen se conservan como contexto de esa decisión.

## Fronteras

Se mantiene el motor OAuth/OIDC actual. No se requiere sustituirlo para corregir el ciclo de vida de los accesos. Los tres proyectos conservan su responsabilidad: auth-server emite y mantiene el estado, auth-rs-lib protege las APIs consumidoras y portal-admin presenta las operaciones autorizadas por el servidor.

| Concepto | Responsabilidad | Estado al empezar el plan |
| --- | --- | --- |
| Sesión OP/SSO | Autenticación del navegador ante el proveedor de identidad | HttpSession y contexto de seguridad; falta agregado persistido propio |
| Transacción de autorización | Solicitud validada, caducidad y comprobaciones de contraseña/MFA/consentimiento | PreAuthContext con identificador independiente |
| Concesión | Usuario, cliente, recursos y permisos autorizados; vida y revocación del acceso | Representada actualmente por una familia de registros Token |
| Familia de refresh | Cadena rotada, detección de reutilización y serialización | familyId apunta todavía al primer Token; SES-02 separará su almacenamiento |
| Credencial | Access token, refresh token o ID token individual | Digests de access/refresh; ID token JWT firmado |
| Sesión del portal/BFF | Autenticación de la aplicación administrativa | SPA con tokens en memoria; BFF pendiente en F5 |

Una etiqueta de dispositivo no acredita identidad. Se asociará a una sesión OP emitida por el servidor y nunca se aceptará un header del cliente como autorización. La expiración por inactividad del navegador no revocará automáticamente concesiones válidas con offline_access.

El núcleo valida solicitudes, credenciales, emisión, introspección y revocación. Los factores aportan evidencia de autenticación vinculada al usuario y a la transacción; no deciden por sí solos el cliente, recurso o privilegios concedidos. Las políticas de contraseña/MFA y los permisos por aplicación se comprueban en el servidor. El portal no es una frontera de autorización. La biblioteca aplica la audiencia y las políticas del recurso consumidor, con denegación ante fallos de consulta según su contrato.

Los modelos siguientes fijan la dirección de SES-02; todavía no son tablas ni endpoints implementados:

| Agregado propuesto | Contrato mínimo |
| --- | --- |
| Sesión OP | ID aleatorio del servidor, usuario, autenticación/factores, creación, última actividad, expiración, estado, razón de revocación y versión |
| Binding OP/cliente | Sesión OP, cliente registrado y estado; no contiene una identidad de usuario alternativa |
| Concesión | ID estable, usuario, cliente, binding opcional, scopes y recurso originales, vencimientos, estado y versión |
| Raíz de familia | ID independiente de Token, concesión, vida absoluta, estado/reutilización y bloqueo transaccional |
| Credencial | Digest, familia, padre/sucesor, formato, vencimiento y revocación; su limpieza no elimina un agregado vivo |

La vinculación OP es opcional en una concesión con acceso offline; su validez no depende de la existencia de una cookie del navegador. Las razones de revocación y las versiones se generan en el servidor. La creación de concesiones y las revocaciones globales deberán compartir una barrera persistida para impedir que una operación concurrente emita credenciales fuera del conjunto revocado.

| Operación de cierre | Efecto observable objetivo | Usuario propio | App admin | Superadmin | Cliente OAuth |
| --- | --- | --- | --- | --- | --- |
| Concesión | Sus access/refresh quedan inactivos y no se renuevan; otras concesiones sobreviven | Sí | Solo mediante contrato acotado a su aplicación; pendiente | Sí | Su credencial en `/revoke` |
| Dispositivo/sesión OP | Invalida la autenticación OP elegida, bindings, concesiones asociadas y transacciones pendientes según el ámbito declarado | Sí; pendiente | Sin permiso global | Sí; pendiente | Sin permiso global |
| Todas las sesiones del usuario | Invalida todas las sesiones OP, concesiones y flujos pendientes del sujeto, conservando otras identidades | Sí, con la política de reautenticación que se concrete; pendiente | Sin permiso global | Sí; pendiente | Sin permiso global |

Los futuros recursos de cuenta tendrán identidad derivada del principal, paginación y validación de alcance en el backend. Los endpoints existentes no adquieren esos efectos por cambiar su etiqueta. El cierre de concesión no se anunciará como cierre de dispositivo. El consentimiento recordado no reemplaza la autenticación ni una política de reautenticación para una operación sensible.

## Primer incremento ejecutable

El recurso existente `/admin/user/{userId}/sessions` representa **accesos autorizados**, no dispositivos ni sesiones SSO. Devuelve una fila por familia con identificador estable `familyId`. Una rotación no crea otra fila ni cambia la fecha original de creación. Una familia sigue visible si tiene una credencial no revocada con access token vigente o refresh token vigente. El access token caducado no oculta una concesión renovable.

`expiresAt` pasa a significar el fin de la vida útil restante del acceso (máximo de los vencimientos utilizables). `accessExpiresAt`, `refreshExpiresAt` y `renewable` distinguen sus credenciales. Un refresh caducado puede coexistir con un access token todavía válido. La renovación no prolonga la fecha absoluta del refresh original.

`POST /admin/user/{userId}/sessions/{sessionId}/revoke` acepta el identificador estable devuelto en el listado. Bloquea la raíz de la familia antes de actualizar sus miembros, igual que la rotación y la revocación OAuth de un refresh token. Una revocación confirmada invalida los descendientes ya emitidos y bloquea la renovación posterior. La operación repetida es idempotente en sus efectos. El identificador de un descendiente no se interpreta como otra sesión.

Los recursos propios siguen limitados al usuario autenticado y al superadmin mediante autorización de método y la política de audiencia administrativa. Ser administrador de una aplicación no concede acceso a concesiones ajenas. Un cliente que usa `/revoke` solo puede afectar a sus credenciales. No se amplían permisos globales para facilitar la interfaz.

No se modifica el esquema en este primer incremento. No hay datos de producción que migrar. El agregado independiente de concesión, el cierre por dispositivo/SSO/todas las sesiones, las barreras entre emisión y revocación global y Back-Channel Logout requieren sus siguientes entregas; no se dan por implementados por corregir el listado.

## Invariantes y límites

- Formato del access token: cliente → aplicación → configuración global. ID token siempre JWT firmado; refresh token opaco. Las personalizaciones no sustituyen claims protegidos.
- PKCE S256, redirect URI exacta, cliente propietario, scopes y recursos autorizados, nonce/state y CSRF conservan sus controles actuales. Discovery anuncia solo capacidades implementadas.
- La introspección del servidor observa la revocación después del commit. Una API que verifica un JWT solo mediante firma y expiración necesita consulta de estado o esperar hasta `exp`; no se promete revocación remota instantánea. Las cachés añaden su propia ventana.
- Revocar una concesión no cancela el consentimiento guardado ni impide que el usuario autorice de nuevo. Revocar la sesión OP es una operación distinta todavía pendiente.
- Un bloqueo SQL de familia no es un protocolo de sesión distribuida. La coordinación de HttpSession entre nodos y las transacciones/outbox se abordan en F8 y SES-05.
- El listado sigue leyendo el historial de tokens del usuario. La paginación/retención y el almacenamiento independiente se abordarán al implementar SES-02; no debe eliminarse la raíz mientras siga siendo el bloqueo de una familia viva.

## Referencias

- [RFC 7009, sección 2.1: política de revocación de credenciales relacionadas](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.1).
- [RFC 7009, sección 3: límites de revocación con tokens autocontenidos](https://www.rfc-editor.org/rfc/rfc7009.html#section-3).
- [RFC 9700, sección 4.14: protección y rotación de refresh tokens](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14).
- [Plan y tareas posteriores](../PLAN_ACCION_IDENTIDAD_2026-10-15.md).
