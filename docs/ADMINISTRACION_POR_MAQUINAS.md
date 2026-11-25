# Administración de personas por clientes de máquina (P2.15)

Un cliente confidencial (p. ej. el backoffice de una aplicación) puede **bloquear, desbloquear y
cerrar las sesiones** de las personas de **su** aplicación con un token `client_credentials`.
Origen: STARGOLD AS-3. Apagado por defecto: sin cliente de máquina configurado, no cambia nada.

## Qué significa «bloquear» para una máquina

Es un bloqueo **en la aplicación**, no de la cuenta global (decisión DA-08):

- La cuenta sigue activa y la persona puede entrar en otras aplicaciones.
- Se revocan los tokens, consentimientos activos, códigos y concesiones de los **clientes de esa
  aplicación**, y `/authorize` y el canje de códigos de esos clientes se deniegan
  (`access_denied` / `invalid_grant`) hasta desbloquear.
- Es idempotente y reversible (`unblock`). Bloquear a la persona de forma global sigue siendo
  cosa del administrador humano (`/admin/.../block`).

## Configuración (una vez, por un administrador)

1. Crear una **audiencia** en la aplicación con valor `auth-server-machine:<CÓDIGO_APP>`
   (el prefijo es `oidc.machine-audience`; las audiencias son únicas, por eso lleva el código).
2. Cliente confidencial con `grantTypes` = `client_credentials`, scopes entre `users.read`,
   `users.block` y `users.sessions.revoke`, y esa audiencia asignada
   ([Client Credentials](CLIENT_CREDENTIALS.md)).

## Uso

```http
POST /token   (client_credentials, scope=users.block, resource=auth-server-machine:MI_APP)

POST /provision/apps/MI_APP/users/{userId}/block            scope users.block
POST /provision/apps/MI_APP/users/{userId}/unblock          scope users.block
POST /provision/apps/MI_APP/users/{userId}/sessions/revoke  scope users.sessions.revoke
GET  /provision/apps/MI_APP/users[/{userId}]                scope users.read
Authorization: Bearer <token>
```

Sin cuerpo. Respuesta `204`. La lectura devuelve, además de los datos de siempre, `enabled`
(estado de la cuenta) y `appBlocked` (bloqueo en esta aplicación), para reconciliar si se pierde o
desordena algún evento del webhook. `userId` es el `sub` (identificador interno) que devuelve la propia API.

## Garantías

- **Solo su aplicación:** el token debe llevar la audiencia de la aplicación de la URL **y** el
  cliente debe pertenecer a ella; si no, `403`. Una persona sin vínculo con la aplicación (rol
  directo o heredado de un grupo) o inexistente da el mismo `404`: no se revela nada de otras apps.
- **Un scope por operación.** `users.read` no permite bloquear. Los roles personales no cuentan.
- **Bearer solo en `/provision/**` y solo de máquina:** se rechaza (`401`) cualquier token cuya
  audiencia no sea `<machine-audience>:<app>` o cuyo `sub` no sea el propio cliente. El token de una
  persona, incluido el del portal de un superadministrador, no sirve aquí. En `/audiences/**` se
  sigue exigiendo Basic. El acceso
  actual por Basic (alta, roles, listado, lectura) sigue igual y **no** sirve para las operaciones
  nuevas.
- **Auditoría** con el `client_id` como actor: `APP_BLOCK_USER`, `APP_UNBLOCK_USER`,
  `APP_REVOKE_USER_SESSIONS`.
- Si la aplicación tiene [webhook de eventos](EVENTOS_DE_USUARIO.md), el bloqueo y el
  desbloqueo emiten `user.blocked` / `user.unblocked`.

## Límite de frecuencia

Cada cliente de máquina tiene **60 escrituras por minuto y aplicación** (bloquear, desbloquear,
revocar sesiones); al superarlo responde `429` con `Retry-After` (P2.18, DA-10). Se cobra después
de autorizar, así que nadie puede gastar el presupuesto de otro cliente. Las lecturas siguen con el
límite general.

La audiencia de máquina `auth-server-machine:<APP>` está reservada: ninguna aplicación puede crear
ni renombrar una audiencia con el prefijo de otra (`422`).

## Límite conocido

No se envía aviso Back-Channel Logout al bloquear en la aplicación: los tokens se revocan en la
siguiente introspección o refresco, y los JWT locales duran hasta su `exp` (máximo 300 s por defecto).
