# Grupos de usuarios

Un **grupo** agrupa usuarios (una empresa, un equipo de soporte). Sirve para dos cosas:

1. **Roles heredados**: los roles de aplicación que se dan al grupo los reciben todos sus miembros, sin asignarlos uno a uno.
2. **Atributos del grupo**: valores que la aplicación cliente lee en el token, por ejemplo qué esquema o pool de base de datos sirve al grupo (`db_schema = cliente_acme`).

## Modelo

- Cada grupo tiene un **código (`slug`)** que no cambia nunca (minúsculas, cifras, `_` y `-`, de 2 a 40 caracteres) y un nombre visible que sí se puede cambiar. **Las aplicaciones deben basarse en el código, nunca en el nombre.**
- Un usuario puede estar en **varios grupos**. No hay subgrupos.
- Un grupo **desactivado** deja de dar roles y desaparece de los tokens; sus miembros se conservan.
- Los grupos separan datos de las aplicaciones, pero **la cuenta sigue siendo única** en todo el servidor (no es multi-inquilino con cuentas aisladas).

## Quién puede qué

| Acción | Quién |
| --- | --- |
| Crear, renombrar, activar/desactivar, eliminar un grupo; nombrar administradores de grupo | Superadmin |
| Añadir miembros | Superadmin, y administrador de ese grupo (con el rol global `admin`) solo si además administra **todas** las aplicaciones cuyos roles lleva el grupo |
| Quitar miembros | Superadmin y administrador de ese grupo (con el rol global `admin`) |
| Dar o quitar un rol de una aplicación al grupo | Superadmin y administrador de esa aplicación |
| Fijar los valores de los atributos del grupo para una aplicación | Superadmin y administrador de esa aplicación |

Un administrador de grupo **no** fija atributos ni roles: la aplicación se fía de ellos, así que solo los controla quien administra esa aplicación. Ojo: quien puede añadir miembros puede darles, de forma indirecta, los roles del grupo; por eso el administrador de grupo lo nombra solo un superadmin y, si el grupo lleva roles de una aplicación que él no administra, no puede añadir miembros (`403 group_grants_foreign_roles`). Quitar miembros sí puede, porque solo resta acceso.

**Los roles `GLOBAL` (`admin`, `superadmin`) no se pueden dar a un grupo**: la administración del servidor es siempre personal.

## En el token

Los atributos de grupo usan los atributos personalizados que ya define cada aplicación (ver [ATRIBUTOS_E_INVITACIONES.md](ATRIBUTOS_E_INVITACIONES.md)). Solo cambia quién guarda el valor: el grupo en vez del usuario.

- Claim `urn:construk:auth:groups:v1` en los tokens de acceso (JWT, introspección y `/userinfo` de tokens opacos), solo si el cliente tiene permitido y pide el scope `attributes`:

```json
"urn:construk:auth:groups:v1": [
  { "slug": "acme", "name": "Acme S.L.", "attributes": { "db_schema": "cliente_acme" } }
]
```

- Lleva **un elemento por cada grupo activo** del usuario, con los atributos de la aplicación del recurso (audiencia), tal como están guardados en cada grupo.
- Además, el claim de atributos (`urn:construk:auth:attributes:v1`) lleva el **valor efectivo** de cada atributo, resuelto por niveles: usuario → grupo activo → cliente → valor por defecto de la aplicación. El grupo activo es el elegido con `group:<slug>` o, sin elección, el único grupo del usuario; con varios grupos y sin elección ese nivel se salta. Detalle en [ATRIBUTOS_E_INVITACIONES.md](ATRIBUTOS_E_INVITACIONES.md).
- Si el usuario está en varios grupos, la aplicación elige por `slug`. Para trabajar con un grupo cada vez (elegirlo en el login o cambiarlo sin volver a entrar), ver [Multigrupo](MULTIGRUPO.md).
- **Roles**: los heredados aparecen junto a los directos en `roles` y en el claim de autorización, con el mismo formato `ROLE_APP_rol`, y también como permisos de sesión del portal.
- **No pongas secretos** (contraseñas, cadenas de conexión) en atributos: solo identificadores.

## API (`/admin/groups`)

`GET /` · `POST /` · `GET|PUT|DELETE /{id}` · `POST /{id}/members` · `DELETE /{id}/members/{userId}` · `PUT /{id}/members/{userId}/admin` · `POST /{id}/roles` · `DELETE /{id}/roles/{app}/{rol}` · `PUT /{id}/attributes/{defId}`.

Portal: **Grupos** en el menú.

## Datos, auditoría y RGPD

- Tablas `oidc_group`, `oidc_group_member`, `oidc_group_admin`, `oidc_group_role`, `oidc_group_attribute`. Migración idempotente: `apps/auth-server/db/2026-11-06_groups.sql` (también en `schema.sql`).
- Auditoría: `CREATE_GROUP`, `UPDATE_GROUP`, `ENABLE_GROUP`, `DISABLE_GROUP`, `DELETE_GROUP`, `ADD/REMOVE_GROUP_MEMBER`, `ADD/REMOVE_GROUP_ADMIN`, `ADD/REMOVE_GROUP_ROLE`, `SET/CLEAR_GROUP_ATTRIBUTE`. El valor del atributo no se guarda en la auditoría.
- Un rol que algún grupo usa no se puede borrar; borrar un atributo borra sus valores en los grupos.
- «Mis datos» incluye los grupos de la persona; eliminar la cuenta la saca de todos los grupos.

## Configuración (exportar/importar)

La copia completa de configuración incluye una sección `groups` (código, nombre, estado, roles como `APP/rol`, atributos como `APP/clave` y aplicación propietaria `ownerApp`), **sin miembros**. Al importar se crean o actualizan los grupos después de las aplicaciones (sus roles y atributos deben existir), nunca se borra nada ni se tocan los miembros. La exportación de una sola aplicación no incluye grupos.

## Grupo activo

Si el usuario está en varios grupos, la aplicación puede pedir el scope `group:<slug>` junto a `attributes`: el claim lleva entonces solo ese grupo. Si el usuario no pertenece a ese grupo (o está desactivado), el claim no se emite. El scope se autoriza por cliente como cualquier otro: un administrador añade exactamente `group:<slug>` a los scopes permitidos del cliente. Con el modo **Multigrupo** del cliente (`SWITCH` o `CHOOSE`) no hace falta darlo de alta: vale cualquier grupo al que pertenezca la persona, se puede elegir en el login y cambiar al renovar el token ([MULTIGRUPO.md](MULTIGRUPO.md)). Sin ningún scope `group:`, el claim sigue llevando todos los grupos.

**Dos modos de trabajo.** Sin scope `group:` la aplicación trabaja con todos los grupos a la vez: el claim lleva todos y los roles de todos se suman (grupos complementarios). Con `group:<slug>` el usuario trabaja en un grupo elegido: el claim lleva solo ese grupo y, de los roles que vienen de grupos, solo cuentan los de ese grupo. Los roles asignados directamente al usuario se conservan siempre. La aplicación sabe en qué modo está mirando el claim: un solo grupo significa que se eligió uno. Esto vale para el claim `urn:construk:auth:authorization:v1`, para `/introspect` y para `/userinfo`; el principal del inicio de sesión del portal sigue sumando todos los roles.

## Aplicación propietaria (P2.23)

Un superadministrador puede asignar a un grupo una **aplicación propietaria** (Grupos › Aplicación propietaria, o `PUT /admin/groups/{id}/owner` con `{"appCode": "…"}` y step-up; `null` la quita; nunca `GLOBAL`). El backend de esa aplicación puede entonces gestionar el grupo con la [API de máquina](ADMINISTRACION_POR_MAQUINAS.md#grupos-p223): crearlo, renombrarlo, fijar sus atributos y roles de la aplicación y añadir o quitar miembros. Los grupos que crea una máquina nacen con su aplicación como propietaria. La propietaria viaja en exportar/importar (`ownerApp`; ausente = sin cambios). Auditoría `SET_GROUP_OWNER`. **Requiere la migración** `2026-11-27_multigrupo_y_api_maquina.sql`.

## Pendiente

- Subgrupos: no previstos salvo necesidad real.
