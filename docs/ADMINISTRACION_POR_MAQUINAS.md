# Administración de personas y grupos por clientes de máquina (P2.15, P2.23)

Un cliente confidencial (p. ej. el backoffice de una aplicación) puede gestionar a las personas y
los grupos de **su** aplicación con un token `client_credentials`, sin entrar en el portal: alta,
roles, atributos, bloqueo, sesiones, recuperación de contraseña, invitaciones y grupos propios.
Origen: STARGOLD AS-3 (bloqueo) y generalización P2.23. Apagado por defecto: sin cliente de
máquina configurado, no cambia nada.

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
2. Cliente confidencial con `grantTypes` = `client_credentials`, los scopes que necesite (tabla
   siguiente; el portal los muestra en Clientes › Permisos) y esa audiencia asignada
   ([Client Credentials](CLIENT_CREDENTIALS.md)).

| Scope | Permite |
| --- | --- |
| `users.read` | Listar y consultar personas, sus roles (`GET …/roles`) y sus atributos |
| `users.write` | Alta o edición (`POST …/users`) y quitar de la aplicación (`DELETE …/users/{id}`) |
| `users.roles` | Dar o quitar roles de la aplicación |
| `roles.write` | Gestionar el **catálogo** de roles de la aplicación: crear, renombrar, describir, borrar si no se usan y sincronizar (P2.27) |
| `users.attributes` | Fijar atributos de la aplicación en una persona |
| `users.block` | Bloquear y desbloquear en la aplicación |
| `users.sessions.revoke` | Cerrar sus sesiones en la aplicación |
| `users.recovery` | Enviar el correo de recuperación de contraseña |
| `users.invite` | Invitar a la aplicación con uno de sus roles |
| `groups.read` | Listar los grupos de la aplicación con sus atributos y los miembros de los propios |
| `groups.write` | Crear grupos propios y cambiar su nombre, estado, roles y atributos |
| `groups.members` | Añadir o quitar personas de la aplicación en sus grupos |
| `brands.write` | Registrar, listar y borrar las marcas de entidad del login de la aplicación (P2.30) |
| `clients.redirects` | Añadir o quitar redirecciones de inicio y de cierre de sesión de los clientes de la aplicación (P2.31) |
| `users.trail` | Consultar y exportar el rastro conservado de sus cuentas borradas, retener el de un incidente y atender peticiones de borrado (AR-8) |

## Uso

Desde Java, el SDK trae `MachineAdminClient` ([auth-rs-lib](../libs/auth-rs-lib/README.md#administración-por-máquina)), que pide y reutiliza los tokens por scope.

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

## Personas (P2.23)

```http
POST   /provision/apps/MI_APP/users                         users.write   {"username","email","roles":[…]}
DELETE /provision/apps/MI_APP/users/{userId}                users.write
PUT    /provision/apps/MI_APP/users/{userId}/roles/{rol}    users.roles
DELETE /provision/apps/MI_APP/users/{userId}/roles/{rol}    users.roles
GET    /provision/apps/MI_APP/users/{userId}/attributes     users.attributes o users.read
PUT    /provision/apps/MI_APP/users/{userId}/attributes/{clave}   users.attributes   {"value":"…"}
POST   /provision/apps/MI_APP/users/{userId}/password-recovery    users.recovery     → 202
POST   /provision/apps/MI_APP/invitations                   users.invite  {"email","role","username"?,"displayName"?}  → 201
GET    /provision/apps/MI_APP/invitations                   users.invite  → pendientes de la aplicación
DELETE /provision/apps/MI_APP/invitations/{id}              users.invite  → 204 (anula una pendiente)
GET    /provision/apps/MI_APP/users?q=texto&limit=50&offset=0   users.read  → cabecera X-Total-Count
```

- **Una máquina nunca fija contraseñas**: `tempPassword` en el alta da `422`. La persona nueva entra
  por invitación (recomendado: crea la cuenta y fija su contraseña), por federación o por
  recuperación si su correo ya está verificado. La recuperación aplica las mismas reglas y límites
  que el formulario público y la respuesta (`202`) no dice si se envió.
- El alta edita a una persona existente solo si pertenece **únicamente** a esta aplicación, como
  el acceso Basic de siempre; si no, `403`. Cambiar el correo o los factores no se hace por aquí.
- **Quitar de la aplicación** borra sus roles directos y atributos de la aplicación, la saca de los
  grupos propiedad de la aplicación y cierra sus sesiones en ella. La cuenta global sigue activa.
- La lista sin parámetros devuelve todo, como antes. Con `q` (usuario o correo), `limit` (1–500,
  100 por defecto) u `offset`, devuelve una página y el total en `X-Total-Count`.
- `username` y `displayName` son propuestas opcionales e independientes de nombre de acceso y nombre completo. Se muestran al abrir la invitación; el nombre completo confirmado se guarda en el perfil. Un usuario propuesto ocupado da `409 {"error":"username_in_use"}`. En `/provision/apps/{app}/users`, un `username` fuera del patrón (3–64 caracteres: letras sin tildes, números, punto, guion y guion bajo; antes se aceptaba texto libre) da `400 {"error":"invalid_username"}`: quien aprovisionaba con el correo o con espacios como nombre de usuario debe adaptarlo. El contrato anterior, solo con correo y rol, sigue funcionando.
- La invitación queda a nombre del cliente (`client:<id>`), con las reglas de siempre: un solo uso,
  7 días, correo no usado y 50 pendientes como máximo por invitador.
- **Correo que ya tiene cuenta (P2.29, AFORIA AF-9).** Por defecto la invitación a un correo en uso da
  `409 email_in_use`. Con `"allowExisting": true` en el cuerpo, la respuesta (`201`) y la lista de
  pendientes son **iguales tenga o no cuenta** ese correo, así la aplicación no puede averiguarlo ni
  enseñárselo a sus administradores. Si la cuenta existe, la persona recibe un correo «te han dado
  acceso» y, al abrir el enlace, la página le ofrece **Aceptar el acceso**: el rol se añade a su
  cuenta (`POST /invitation/join`), sin crear otra, sin iniciar sesión y sin tocar su contraseña ni
  sus factores. Nada se concede hasta que acepta. Solo vale para cuentas activas con ese correo
  **verificado**; en otro caso el enlace responde como uno caducado. Auditoría: `ADD_USER_ROLE` e
  `INVITATION_ACCEPTED`, y el evento `user.roles_changed` si la aplicación lo tiene activado.
  Recomendación: quien ya esté en la aplicación recibe roles con `PUT …/roles/{rol}`; la invitación
  con `allowExisting` es para un correo del que la aplicación no sabe nada.
- **Anular una invitación** (p. ej. un correo mal escrito, Residencia AR-6): la máquina ve y anula
  las invitaciones **pendientes de su aplicación**, las enviase ella o un administrador (igual que al
  reinvitar el mismo correo). El `id` es el que devolvió el `201`. Una de otra aplicación, ya
  aceptada, caducada, anulada o inexistente da el mismo `404 invitation_not_found`. Se audita como
  `REVOKE_INVITATION` con el cliente como actor; el enlace del correo deja de servir al momento.

## Catálogo de roles (P2.27)

La aplicación puede mantener sus roles en Auth Server sin pasar por el portal, por ejemplo
sincronizándolos al arrancar desde los que define su código.

```http
GET    /provision/apps/MI_APP/roles/catalog          users.read, users.roles o roles.write → [{"name","description"}]
POST   /provision/apps/MI_APP/roles                  roles.write  {"name","description"?}  → 201
PATCH  /provision/apps/MI_APP/roles/{rol}            roles.write  {"name"?, "description"?}  (descripción vacía = borrarla)
DELETE /provision/apps/MI_APP/roles/{rol}            roles.write  → 204
POST   /provision/apps/MI_APP/roles/sync             roles.write  {"roles":[{"name","description"?}], "dryRun"?}
```

- `GET /roles` sigue devolviendo solo los nombres, como antes.
- **Nombres:** 1–64 caracteres, letras, números y `_ . : -`, sin espacios, empezando por letra o
  número (`422 invalid_role_name`). Descripción de hasta 255 caracteres sin caracteres de control
  (`422 invalid_description`). Repetido: `409 role_exists`. Como mucho 200 roles por aplicación
  (`409 too_many_roles`).
- **Borrar** solo si nadie lo usa: personas, grupos, permisos de endpoints, invitaciones pendientes
  o el rol por defecto del registro abierto; si no, `409 role_in_use`. Antes de borrar, la
  aplicación quita el rol a quien lo tenga.
- **Renombrar** cambia el valor en los tokens nuevos de todas las personas con ese rol; las
  invitaciones pendientes se actualizan para que sigan sirviendo. Los permisos de endpoints van por
  identificador y no se pierden.
- **Sincronizar** crea los que faltan y actualiza la descripción de los que la traen distinta.
  **Nunca borra:** los roles que existen y no vienen en la lista se devuelven en `extra`, con
  `inUse`, para que alguien decida. Todo o nada (un nombre inválido o repetido rechaza la lista
  entera, `422 duplicate_role`). Con `"dryRun": true` solo informa. Respuesta:
  `{"dryRun","created":[…],"updated":[…],"unchanged":[…],"extra":[{"name","description","inUse"}]}`.
  Las escrituras del catálogo de una aplicación se atienden de una en una: si dos sincronizaciones
  o altas coinciden, la segunda espera y ve lo que hizo la primera (`unchanged`, o `409
  role_exists` en un alta), nunca un error del servidor.
- Los roles de una aplicación solo dan permisos dentro de ella. La administración de Auth Server va
  por roles globales y administradores de aplicación, que esta API no puede tocar (`GLOBAL` da
  `403`). Auditoría: `CREATE_ROLE`, `UPDATE_ROLE`, `DELETE_ROLE` y `SYNC_ROLES`, con el cliente como
  actor.
- Para enterarse de los cambios de roles hechos en el portal, activar los
  [eventos de roles del webhook](EVENTOS_DE_USUARIO.md#eventos-de-roles-p227).

## Roles gestionados por la aplicación (espejo, 08-12-2026)

Patrón recomendado cuando la aplicación decide sus propios roles y permisos (Residencia D-148, Gestión):
la aplicación es la **única fuente de verdad** y Auth Server guarda una copia para que el portal y los
tokens muestren los roles de verdad en lugar de un rol genérico de acceso.

1. Al arrancar y tras cada cambio, `POST …/roles/sync` con el catálogo de la aplicación (nombre =
   código estable del rol, descripción = nombre legible). La sincronización nunca borra.
2. `GET …/users` devuelve los roles directos de cada persona; la aplicación da con
   `PUT …/roles/{rol}` los que falten y quita con `DELETE …/roles/{rol}` los suyos que ya no tiene.
   **Primero dar, después quitar**, para que nadie pase por un momento sin roles.
3. El rol genérico de acceso (p. ej. `usuario`) se quita solo a quien ya tiene un rol de verdad. Quien
   no tiene ningún rol en la aplicación no tiene roles aquí y no entra.
4. Las invitaciones llevan uno de los roles elegidos; si el correo puede tener cuenta de otra
   aplicación, con `allowExisting: true`.
5. Los cambios hechos en el portal sobre roles de la aplicación se deshacen en el siguiente repaso: se
   cambian en la aplicación. Los roles creados solo en el portal no se tocan.

Scopes: `users.read`, `users.roles` y `roles.write` (más `users.invite` para invitar). Con el
[webhook de roles](EVENTOS_DE_USUARIO.md#eventos-de-roles-p227) la aplicación puede además enterarse
al momento de un cambio hecho en el portal.

### Clientes de máquina oficiales

| Aplicación | Cliente | Scopes |
| --- | --- | --- |
| `RESIDENCIA` | `residencia-gestion-maquina` ([residencia.json](../config/apps/residencia.json)) | `users.read`, `users.write`, `users.roles`, `roles.write`, `users.attributes`, `users.block`, `users.sessions.revoke`, `users.recovery`, `users.invite` |
| `AFORIA` | `aforia-maquina` ([aforia.json](../config/apps/aforia.json)) | los mismos |
| `MARKETPLACE` | `marketplace-machine` ([marketplace.json](../config/apps/marketplace.json)), audiencia `auth-server-machine:MARKETPLACE` | los mismos |
| Gestión (`CONSGEST`) | `consbonela-gestion-maquina`, se crea en el portal (no hay documento oficial de Gestión) | los mismos |

Una configuración ya importada no cambia sola: en el portal, Clientes › *cliente* › Permisos, marcar
los scopes nuevos (o volver a importar el documento, que nunca toca secretos). **`users.write` no
sirve para dar acceso a una persona nueva**: la máquina nunca fija contraseñas y la recuperación solo
se envía a correos verificados, así que una cuenta creada así no puede entrar hasta que use una
invitación o un proveedor federado. Para personas nuevas, invitación.

## Grupos (P2.23)

Un superadministrador puede nombrar una **aplicación propietaria** de un grupo (Grupos › Aplicación
propietaria, o `PUT /admin/groups/{id}/owner`). Los grupos que crea la máquina nacen como suyos.

```http
GET    /provision/apps/MI_APP/groups                        groups.read
GET    /provision/apps/MI_APP/groups/{slug}                 groups.read
GET    /provision/apps/MI_APP/groups/{slug}/members         groups.read   (solo grupos propios)
POST   /provision/apps/MI_APP/groups                        groups.write  {"slug","name"}  → 201
PATCH  /provision/apps/MI_APP/groups/{slug}                 groups.write  {"name"?, "enabled"?}
PUT    /provision/apps/MI_APP/groups/{slug}/attributes/{clave}    groups.write  {"value":"…"}
PUT    /provision/apps/MI_APP/groups/{slug}/roles/{rol}     groups.write
DELETE /provision/apps/MI_APP/groups/{slug}/roles/{rol}     groups.write
PUT    /provision/apps/MI_APP/groups/{slug}/members/{userId}      groups.members
DELETE /provision/apps/MI_APP/groups/{slug}/members/{userId}      groups.members
```

- La lista incluye los grupos propios y los que llevan roles o atributos de la aplicación, cada uno
  con `owned` y **solo los atributos de esta aplicación**. Sirve, por ejemplo, para que el backend
  cree al arrancar un pool por grupo ([Multigrupo](MULTIGRUPO.md)).
- Solo se modifican los grupos propios; uno ajeno da el mismo `404` que uno inexistente.
- Solo se añaden personas ya vinculadas a la aplicación. Si un administrador dio al grupo roles
  de otra aplicación, la máquina ya no puede añadir ni quitar miembros (`403 group_grants_foreign_roles`).
- La lista de miembros solo muestra personas vinculadas a la aplicación. Si un administrador metió en
  el grupo a alguien que la aplicación no conoce, la máquina no puede darle al grupo roles de la
  aplicación (`403 group_has_unlinked_members`): así no amplía su propio alcance.
- Cada aplicación puede ser propietaria de 200 grupos como mucho (`409 too_many_groups`).
- No se borran grupos por máquina: se desactivan (`"enabled": false`).
- **En los atributos van referencias, no secretos** (nada de cadenas de conexión ni contraseñas).

## Redirecciones de los clientes (P2.31)

Para que cada cliente de la aplicación (por ejemplo, cada entidad de AFORIA con su dominio propio)
tenga su dirección de vuelta sin pasar por el portal:

```http
GET    /provision/apps/MI_APP/clients/{clientId}/redirects                  clients.redirects
POST   /provision/apps/MI_APP/clients/{clientId}/redirects                  clients.redirects  {"uri":"https://…","kind":"login"|"logout"}
DELETE /provision/apps/MI_APP/clients/{clientId}/redirects?uri=…&kind=…     clients.redirects
```

Las tres responden `200` con `{"clientId","redirectUris":[…],"postLogoutRedirectUris":[…]}`.
`kind` es `login` (redirección del inicio de sesión, por defecto) o `logout` (vuelta tras cerrar
sesión); otro valor da `400 invalid_kind`.

Una redirección ajena desviaría el inicio de sesión, así que las reglas son más estrictas que en el
portal:

- **Solo URL exactas HTTPS** con un nombre de dominio en minúsculas y ASCII (sin IP, sin usuario, sin
  `?` ni `#`, puerto válido, ≤ 512 caracteres). Lo demás da `422 invalid_redirect_uri`. Un dominio
  internacional se escribe en su forma `xn--…`.
- **Solo clientes de su aplicación:** uno ajeno o inexistente da el mismo `404 client_not_found`.
- **Tope por lista:** 50 por cliente y lista (`409 too_many_redirects`); se ajusta con
  `oidc.machine-redirects-per-client` (1–500).
- **Nunca la última** redirección de un cliente que inicia sesión de personas (`409 last_redirect`).
- **Nunca en un cliente con sujeto por pares** (`pairwise`): un dominio nuevo cambiaría los
  identificadores que entrega (`409 pairwise_client`). Esos se siguen gestionando en el portal.
- Añadir una que ya está o quitar una que no está no cambia nada (idempotente, sin auditar de nuevo).
- Cuenta en el límite de escrituras de la máquina y se audita con el `client_id` como actor:
  `MACHINE_ADD_REDIRECT_URI`, `MACHINE_REMOVE_REDIRECT_URI`, `MACHINE_ADD_POST_LOGOUT_URI` y
  `MACHINE_REMOVE_POST_LOGOUT_URI`, con la dirección en el detalle. No emite evento de webhook.
- El cambio vale al momento en todas las instancias (se lee de la base en cada autorización).

## Marcas de entidad en el login (P2.30)

Una aplicación con varias entidades (por ejemplo, los clubes de AFORIA) puede mostrar en el login la
marca de cada una. La regla y el detalle están en
[Marca por aplicación › Marcas de entidad](MARCA_POR_APLICACION.md#marcas-de-entidad-p230).

```http
GET    /provision/apps/MI_APP/brands            brands.write  → [{"slug","hosts","branding"}]
PUT    /provision/apps/MI_APP/brands/{slug}     brands.write  {"hosts":["entradas.club.example"],"title"?,"color"?,"message"?,"logo"?,"texts"?,"palette"?,"footer"?}
DELETE /provision/apps/MI_APP/brands/{slug}     brands.write  → 204 (idempotente)
```

Errores: `422 invalid_brand_slug` (minúsculas, números y guiones, hasta 64), `422
invalid_brand_host` (de 1 a 10 dominios en minúsculas y ASCII, sin IP), `422 invalid_branding`
(mismas reglas de formato que la marca de la aplicación), `409 host_in_use` (el dominio ya es de
otra marca de la aplicación) y `409 too_many_brands` (1000 por aplicación;
`oidc.machine-brands-per-app`). Auditoría: `MACHINE_PUT_BRAND` (con los dominios) y
`MACHINE_DELETE_BRAND`.

## Rastro de cuentas borradas (AR-8)

Scope `users.trail`. Solo lo de la propia aplicación: su parte del apartado de cuentas borradas y
los accesos por sus clientes; cualquier otra persona, el mismo `404`. Cada consulta queda en la
auditoría con el cliente como autor. Contexto y plazos en [PRIVACIDAD.md](PRIVACIDAD.md#borrado-con-rastro-conservado-ar-8).

```text
GET  /provision/apps/MI_APP/erasure-policy                       → {keepTrail, trailDays, effectiveDays, selfEraseMode, …}
GET  /provision/apps/MI_APP/erased-accounts                      → [{userId, usuario, nombre, ultimoCorreo, origen, borrada, conservarHasta, retenida}]
GET  /provision/apps/MI_APP/erased-accounts/{userId}?offset=0&limit=100
     → {userId, cuentaBorrada, accesosTotal, desde, accesos:[{cuando, origen, paso, correcto, motivo, cliente, aplicacion, ip, navegador, sid}], retenciones}
GET  /provision/apps/MI_APP/trail/{userId}/export?offset=0&limit=1000
     → {algorithm:"SHA-256", sha256, generated, content}   (content = texto JSON exacto; cabecera X-Trail-SHA256)
GET  /provision/apps/MI_APP/trail-holds
POST /provision/apps/MI_APP/trail-holds                          {"userId","reason","factsFrom"?,"factsUntil"?} → 201
POST /provision/apps/MI_APP/trail-holds/{id}/release             {"reason"} → 200 (409 si ya estaba liberada)
GET  /provision/apps/MI_APP/erasure-requests
POST /provision/apps/MI_APP/erasure-requests/{id}/resolve        {"status":"DONE"|"CANCELLED","note"?}
```

- `origen` de un acceso: `SIGN_IN` (inicio de sesión completo, con el `sid` que recibió la
  aplicación en el token de identidad) o `STEP` (paso de contraseña o segundo factor, con
  `correcto` y `motivo`). `cuando` en UTC con precisión de microsegundos.
- Para una persona viva o una cuenta borrada sin apartado, la ficha y la exportación solo se abren
  si la aplicación tiene una **retención activa** sobre ella (si no, `404`), y muestran los accesos
  por sus clientes aún guardados (180 días); la retención los conserva hasta liberarla.
- `limit` como mucho 1000 por llamada; `accesosTotal` dice cuántos hay para pedir el resto.
- Las retenciones y las peticiones son escrituras: comparten el límite de frecuencia de la API.
- Requiere que el superadministrador marque `users.trail` en el cliente (portal › Clientes ›
  Permisos). La política de la aplicación (conservar el rastro, plazo, modo petición) solo la
  cambia la superadministración desde el portal.

## Errores

Todas las respuestas de error de `/provision/**` que vienen de una regla de negocio llevan un
código estable en el cuerpo, `{"error":"<código>"}` (además del estado HTTP y, en los `429`, de
`Retry-After`). Por ejemplo, `409 {"error":"email_in_use"}` al invitar un correo que ya tiene cuenta,
`429 {"error":"too_many_invitations"}`, `502 {"error":"mail_not_sent"}`, `404
{"error":"invitation_not_found"}` o `403 {"error":"group_grants_foreign_roles"}`. Si la regla no
tiene código propio, el cuerpo lleva el nombre del estado (`forbidden`, `not_found`…); nunca un
texto libre ni detalles internos. Los `401` y `403` del control de acceso (token o scope) los
responde la capa de seguridad, como antes.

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
  `APP_REVOKE_USER_SESSIONS`, `MACHINE_PROVISION_USER`, `MACHINE_REMOVE_USER_FROM_APP`,
  `ADD/REMOVE_USER_ROLE`, `SET/CLEAR_USER_ATTRIBUTE` (sin el valor), `MACHINE_PASSWORD_RECOVERY`,
  `INVITE_USER` y las de grupos (`CREATE_GROUP`, `ADD_GROUP_MEMBER`…).
- Las escrituras llevan `Content-Type: application/json` aunque no tengan cuerpo (`415` si falta).
- **DPoP (P2.24):** un cliente de máquina con «Exigir DPoP» recibe tokens ligados a su clave y los
  usa en `/provision/**` con `Authorization: DPoP <token>` y una prueba `DPoP` nueva en cada
  petición (RFC 9449 §7: `htm`, `htu` con la dirección pública del emisor y `ath`). Una prueba
  repetida, de otra clave, de otro método o ausente da `401`; un token ligado enviado como `Bearer`
  también. Los clientes sin el ajuste siguen igual con `Bearer`. El registro de pruebas ya usadas es
  por instancia, como en `/userinfo` (P3.2).
- Si la aplicación tiene [webhook de eventos](EVENTOS_DE_USUARIO.md), el bloqueo y el
  desbloqueo emiten `user.blocked` / `user.unblocked`.

## Límite de frecuencia

Cada cliente de máquina tiene **60 escrituras por minuto y aplicación**, compartidas por todas las
operaciones de escritura (alta, roles, atributos, bloqueo, sesiones, recuperación, invitaciones y
grupos); al superarlo responde `429` con `Retry-After` y el cuerpo
`{"error":"too_many_requests","retry_after":<segundos>}` (P2.18, DA-10; cuerpo desde DA-37). Para una carga masiva se
puede subir con `AUTH_MACHINE_ADMIN_WRITES_PER_MINUTE`. Se cobra después
de autorizar, así que nadie puede gastar el presupuesto de otro cliente. Las lecturas siguen con el
límite general.

La audiencia de máquina `auth-server-machine:<APP>` está reservada: ninguna aplicación puede crear
ni renombrar una audiencia con el prefijo de otra (`422`).

## Límite conocido

No se envía aviso Back-Channel Logout al bloquear en la aplicación: los tokens se revocan en la
siguiente introspección o refresco, y los JWT locales duran hasta su `exp` (máximo 300 s por defecto).
