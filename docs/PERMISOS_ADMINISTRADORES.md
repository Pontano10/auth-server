# Permisos de los administradores

Hay dos niveles de administración en el portal:

- **Superadmin** (rol `GLOBAL:superadmin`): administra el servidor entero.
- **Administrador de aplicación** (rol `GLOBAL:admin` y, además, asignado por un superadmin a una o varias aplicaciones en «Admins de gestión»). Solo ve y gestiona las aplicaciones que tiene asignadas. Con el rol `admin` pero sin ninguna aplicación asignada no gestiona nada.

La regla de fondo: **un administrador de aplicación gestiona el acceso a su aplicación, nunca el de otras ni la identidad de las personas**. La identidad (correo, contraseña, MFA, bloqueo) es común a todas las aplicaciones, así que cambiarla afecta a áreas que no son suyas y queda para el superadmin.

## Qué puede hacer un administrador de aplicación (solo en sus aplicaciones)

| Área | Puede |
| --- | --- |
| Aplicación | Verla en el listado y en su ficha (solo las asignadas) |
| Usuarios de la aplicación | Listar y buscar a quienes tienen algún rol en ella; abrir su ficha; dar y quitar roles de la aplicación (con reautenticación reciente) |
| Usuarios que ya existen en el sistema | Buscarlos por **email o nombre de usuario exactos** y añadirlos a la aplicación dándoles roles, sin crear la cuenta de nuevo (`POST /admin/apps/{app}/users/lookup` y después `PUT /admin/apps/{app}/users/{id}/roles`) |
| Invitaciones | Invitar por email con un rol de su aplicación; ver y revocar las invitaciones que ha enviado |
| Clientes OIDC | Crear, ver y editar los clientes de su aplicación |
| Audiencias | Ver audiencias y políticas de endpoints; asignar audiencias de su aplicación a sus clientes |
| Atributos | Definir los atributos de su aplicación y fijar sus valores a usuarios y grupos |
| Grupos | Dar y quitar al grupo roles de su aplicación. Si además es administrador de ese grupo: quitar miembros, y añadirlos solo si administra **todas** las aplicaciones cuyos roles lleva el grupo |

## Qué no puede hacer (solo superadmin)

- Ver el directorio completo de usuarios (`/admin/users*`), crear cuentas, cambiar usuario, email, contraseña o MFA, bloquear o desbloquear cuentas, ver o borrar datos personales.
- Crear, editar o borrar aplicaciones, roles, audiencias y políticas de endpoints; borrar clientes.
- Políticas de seguridad y de sesión, claves de firma, proveedores de identidad, acceso por email, tarjetas de coordenadas, auditoría, actividad y exportar o importar la configuración.
- Nombrar administradores de aplicación o de grupo; crear, renombrar o borrar grupos.
- Cualquier cosa de la aplicación `GLOBAL`, y dar roles `GLOBAL` (ni directamente, ni por invitación, ni por grupo).

## Decisiones de la revisión del 15/11/2026

1. **Añadir usuarios existentes sin verlos todos.** La búsqueda solo acepta coincidencia exacta del email (sin distinguir mayúsculas) o del nombre de usuario. Así el administrador puede incorporar a alguien cuyo dato conoce, pero no puede recorrer el directorio con búsquedas parciales. El dato viaja en el cuerpo de la petición (no queda en URLs ni registros de acceso) y cada búsqueda se audita como `LOOKUP_USER`, con el resultado (`found` o `not_found`). La respuesta solo trae usuario, email, si está activo y sus roles en esa aplicación.
2. **Grupos que dan acceso a otras áreas.** Añadir un miembro a un grupo le da todos los roles del grupo. Antes, un administrador de grupo podía así dar roles de aplicaciones que no administra. Ahora, si el grupo lleva algún rol de una aplicación que no administra, la petición devuelve `403 group_grants_foreign_roles`. Quitar miembros sigue permitido porque solo resta acceso.
3. **Invitación a un email que ya tiene cuenta.** Sigue respondiendo `409 email_in_use`; en ese caso se usa «Añadir usuario existente» en la pestaña de usuarios de la aplicación.

## Pendiente de revisar

- En sus clientes, el administrador de aplicación puede desactivar el MFA propio del cliente y alargar la duración de los tokens. La política de seguridad del superadmin (global, por aplicación o por cliente) sigue mandando para el MFA, pero no hay un tope de duración de tokens. Si se quiere, añadir un máximo fijado por el superadmin.
- Puede fijar atributos de su aplicación a una cuenta que todavía no tiene roles en ella. No expone datos de esa cuenta y el valor solo viaja en los tokens de su aplicación, así que se deja así.
