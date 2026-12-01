# Atributos personalizados e invitaciones

## Atributos personalizados

Cada aplicación puede definir hasta 20 atributos propios para sus usuarios (departamento, nº de empleado, «es externo»…).

- **Definición** (portal: Aplicaciones → la app → «Atributos»): clave en minúsculas (`department`), nombre visible y tipo (texto, número o sí/no). La clave y el tipo no se pueden cambiar después, porque las aplicaciones leen la clave del token; sí se puede renombrar la etiqueta.
- **Valores de usuario** (portal: Usuarios → un usuario → Perfil → «Atributos de las aplicaciones»): los fijan los administradores de esa aplicación (o un superadmin). **La propia persona no los edita**: una aplicación puede fiarse de ellos. Hasta 256 caracteres, sin caracteres de control. Un valor vacío lo borra.
- **Valores por niveles**: además del valor de cada usuario, un atributo puede tener valor en otros tres niveles. El token lleva para cada atributo el **valor efectivo**, el del nivel más concreto que lo tenga:
  1. **Usuario**: el valor propio de la persona.
  2. **Grupo activo**: el del grupo que la aplicación eligió con el scope `group:<slug>` o, si no eligió ninguno, el del único grupo activo del usuario. Si el usuario está en varios grupos y la aplicación no elige, este nivel se salta (el claim de grupos sigue listándolos todos; ver [GRUPOS.md](GRUPOS.md)).
  3. **Cliente**: el valor fijado para el cliente por el que entra la persona (portal: Aplicaciones → la app → «Atributos» → «Valores por cliente»). Solo para clientes de esa misma aplicación.
  4. **Valor por defecto** de la aplicación (portal: «Editar» en el atributo).

  Un nivel vacío no fuerza «sin valor»: hereda del siguiente. Los fijan los administradores de la aplicación o un superadmin. API: `PUT /admin/apps/{app}/attributes/{id}/default`, `GET /admin/apps/{app}/clients/{clientId}/attributes` y `PUT /admin/apps/{app}/clients/{clientId}/attributes/{id}`, todos con cuerpo `{"value": "…"}` (vacío borra).
- **Token**: los tokens de acceso (JWT y también opacos, a través de `/userinfo` y de la introspección) llevan el claim `urn:construk:auth:attributes:v1`, un objeto `{clave: valor}` con los atributos de **la aplicación del recurso (audiencia)**. Solo si el cliente tiene permitido el scope `attributes` y lo pide. Sin ese scope o sin valores, no hay claim. Los números salen como número y los sí/no como booleano. Un cambio de valor (de cualquier nivel) se ve en los tokens nuevos; los ya emitidos caducan con normalidad (15 minutos por defecto).
- **Auditoría**: crear, renombrar y borrar definiciones y fijar o borrar valores queda registrado (`CREATE_ATTRIBUTE`, `UPDATE_ATTRIBUTE`, `DELETE_ATTRIBUTE`, `SET_USER_ATTRIBUTE`, `CLEAR_USER_ATTRIBUTE`, `SET/CLEAR_ATTRIBUTE_DEFAULT`, `SET/CLEAR_CLIENT_ATTRIBUTE`). **El valor no se guarda en la auditoría**, porque es un dato personal.
- **RGPD**: la descarga de «mis datos» incluye los atributos y eliminar la cuenta borra los valores.
- Borrar una definición borra sus valores de todos los niveles. Borrar un cliente borra sus valores.
- **Exportar/importar**: las definiciones, su valor por defecto y los valores por cliente viajan con la aplicación ([TRANSFERENCIA_CONFIGURACION.md](TRANSFERENCIA_CONFIGURACION.md)); los valores de usuario no, porque son datos personales.

## Invitación por registro

Un administrador invita a una dirección de correo; la persona confirma o elige su nombre de usuario y su contraseña.

- **Nombre de usuario y nombre completo**: la invitación admite `username` y `displayName` opcionales e independientes. El usuario de acceso tiene 3–64 caracteres (letras ASCII, números, punto, guion y guion bajo); el nombre completo del perfil, hasta 100 y sin caracteres de control. La invitación no reserva el usuario: se valida su disponibilidad al enviarla y de nuevo al aceptarla. El nombre confirmado se guarda en el perfil y se publica como `name` con el scope `profile`. Las invitaciones anteriores siguen funcionando.
- **Formulario**: `POST /invitation/options` recibe `credential` en el cuerpo, con CSRF, y devuelve los valores propuestos solo si el enlace es válido y pendiente, sin consumirlo ni poner el secreto en la URL. `POST /invitation/accept` admite también `displayName`; si se omite conserva el de la invitación y, si se envía vacío, no guarda un nombre de perfil. Una vez aceptada se eliminan las propuestas de la invitación; el nombre completo queda en el perfil.
- **Actualización**: aplicar `apps/auth-server/db/2026-12-03_nombres_de_registro.sql` antes del servidor nuevo y antes de actualizar residencia-gestion (V22).

- **Quién invita** (portal: Usuarios → «Invitar por correo»): un superadmin, sin rol o con un rol de cualquier aplicación; un administrador de aplicación, solo con un rol de una aplicación que administra. **Los roles globales (`admin`, `superadmin`) nunca se dan por invitación**: siguen siendo un paso aparte de un superadmin.
- **Correo que ya tiene cuenta (P2.29)**: solo en invitaciones de un cliente de máquina con `allowExisting` ([guía](ADMINISTRACION_POR_MAQUINAS.md)). `POST /invitation/options` devuelve `existing: true` y la página muestra **Aceptar el acceso** en lugar del formulario; `POST /invitation/join` (mismo `credential`, con CSRF) añade el rol a la cuenta y responde `{"outcome":"joined"}`, o `422` con `credential` ante cualquier enlace que no sirva. Las invitaciones desde el portal siguen rechazando un correo en uso.
- **Enlace**: de un solo uso y caduca a los 7 días. El secreto viaja en el fragmento de la URL (`invitation.html#…`), así que no llega a ningún registro del servidor ni a la cabecera `Referer`; la página lo quita de la barra de direcciones. En la base de datos solo se guarda su hash SHA-256.
- **Mensaje**: va en español e inglés a la vez (aún no se sabe el idioma de quien lo recibe), con la fecha de caducidad en UTC y parte de texto plano. Si la invitación da un rol en una aplicación, usa el nombre y el color de la marca de esa aplicación; sin rol, la marca de la plataforma.
- **Al aceptar**: se crea la cuenta con el correo ya verificado (la persona ha leído el mensaje) y con el rol de la invitación. Se aplican la política y el historial de contraseñas. Los enlaces erróneos, usados, anulados o caducados dan todos la misma respuesta. El formulario público tiene límite de intentos por IP.
- **Reenviar**: una invitación nueva al mismo correo anula la anterior. Cada administrador puede tener hasta 50 pendientes. Si el correo no sale, la invitación se anula y el portal avisa. No se puede invitar a un correo que ya tiene cuenta.
- **Anular**: el que invitó o un superadmin, desde la lista de pendientes.
- **Datos**: la invitación guarda el correo hasta un día después de caducar y entonces se borra. Quedan registradas `INVITE_USER`, `REVOKE_INVITATION` e `INVITATION_ACCEPTED`.

## Reglas comunes del nombre de acceso

Las altas por administración, aprovisionamiento, autorregistro e invitación aplican `UsernamePolicy`: 3–64 caracteres, `[A-Za-z0-9._-]`. El nombre completo se guarda por separado en el perfil. Los identificadores antiguos siguen sirviendo para iniciar sesión; se valida la regla nueva cuando se cambia el usuario, sin exigir renombrar una cuenta al editar otros datos. El alta administrativa no permite fijar el UUID ni elegir WebAuthn antes de enrolar una passkey. El correo administrativo se valida como correo y las contraseñas temporales siguen la política global (máximo de petición: 128).
