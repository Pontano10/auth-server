# Privacidad y datos personales (RGPD)

Este documento resume qué datos personales guarda el servidor, para qué, durante cuánto tiempo y cómo se ejercen los derechos de las personas. Sirve de base para la política de privacidad pública (`/privacidad`) y para el registro de actividades de tratamiento. No es asesoramiento jurídico: conviene que lo revise quien lleve la parte legal antes de publicarlo.

## Qué se guarda

| Dato | Para qué | Base legal | Plazo |
|---|---|---|---|
| Usuario, correo, contraseña (Argon2) | Prestar el servicio de acceso | Ejecución del contrato / servicio | Mientras exista la cuenta |
| Factores (TOTP, passkeys, tarjeta de coordenadas, códigos de respaldo) | Seguridad de la cuenta | Interés legítimo (seguridad) | Hasta que se quitan o se elimina la cuenta |
| Datos personales opcionales: nombre, cargo, teléfono, idioma, zona horaria, foto | Que la persona se identifique ante quien administra | Consentimiento (los rellena ella, todos opcionales) | Hasta que los borra o elimina la cuenta |
| Intentos de acceso: **IP en claro**, navegador (texto del User-Agent), aplicación, resultado, hora | Seguridad (fuerza bruta, accesos sospechosos) y defensa ante reclamaciones | Interés legítimo (seguridad y defensa jurídica) | **180 días** |
| Huellas (hash) de IP y navegador de accesos correctos | Detectar un navegador nuevo y avisar por correo | Interés legítimo (seguridad) | Se conservan; no permiten recuperar la IP |
| Etiqueta del navegador en la sesión («Chrome en Windows») | Que la persona reconozca sus sesiones | Interés legítimo | Mientras dura la sesión y su retención |
| Registro de auditoría de administración | Trazabilidad y seguridad | Interés legítimo / obligación de seguridad | **1 año** |
| Permisos dados a aplicaciones (consentimientos) | Funcionamiento de OpenID Connect | Consentimiento | Hasta que se revocan |

No se guarda la IP de tokens ni de llamadas a las APIs, y las IP no salen del servidor (no hay analítica ni terceros).

## Quién puede ver qué

- La IP y el navegador de los accesos **solo los ve un superadministrador** (Usuarios → Historial de accesos). Cada consulta queda en la auditoría como `VIEW_LOGIN_HISTORY`.
- Los datos personales y la foto los edita **solo la propia persona**; un superadministrador puede leerlos.
- El resto de administradores no ve ninguno de estos datos.

## Derechos de las personas

Desde **Mi perfil → Privacidad** cada persona puede:

- **Acceso y portabilidad:** «Descargar mis datos» genera un JSON con la cuenta, los datos personales, los roles, los permisos dados, los accesos de los últimos 180 días (los 200 más recientes; el archivo indica si se ha recortado) y los registros de actividad sobre su cuenta. Un superadministrador puede obtener la misma copia (`GET /admin/user/{id}/data-export`).
- **Rectificación:** edita sus datos personales y su correo desde el propio perfil.
- **Supresión:** «Eliminar mi cuenta» (necesita haber iniciado sesión hace menos de cinco minutos). Cierra todas las sesiones, borra datos personales, foto, factores, permisos, roles, historial de contraseñas y subjects por aplicación, y **anonimiza** la cuenta (usuario `eliminado-xxxxxxxx`, sin correo, desactivada). La fila se conserva para que la auditoría y los tokens caducados sigan apuntando a un identificador opaco que ya no lleva a una persona. No se puede eliminar una cuenta con rol de administración: primero hay que quitárselo.
- **Limitación del plazo:** los accesos con IP se conservan hasta cumplir 180 días aunque se elimine la cuenta, porque son los que sirven para defender derechos (art. 17.3.e RGPD). La limpieza es automática (ver abajo).

## Limpieza automática

El trabajo de retención (cada 15 minutos, ver `docs/OPERATIONS.md`) borra los intentos de acceso a los 180 días y, en los accesos correctos, **vacía la IP y el navegador** pasado ese plazo conservando solo las huellas. La auditoría se borra al año. Los plazos se ajustan con las propiedades de retención.

## Uso para acciones legales

Para identificar de dónde se conectó una cuenta hace falta la **IP con su fecha y hora exactas**, que están en el historial (hora en UTC en la base de datos). Con eso, un juzgado puede pedir a la operadora quién tenía esa IP en ese momento. Conviene exportar las evidencias antes de que venzan los 180 días y guardarlas aparte con el motivo de la conservación.

## Seguridad de estos datos

- Acceso restringido a superadministradores, con auditoría de cada consulta de IP.
- Las copias de seguridad se cifran (restic) y la base de datos solo es accesible desde la red interna.
- La foto se valida por su contenido (PNG, JPEG o WebP, 40 KiB como máximo) y nunca se sirve como archivo: viaja en base64 dentro de JSON y se pinta como `data:`.

## Datos opcionales como claims OIDC (decidido)

Solo salen a una aplicación si la persona la ha autorizado con el scope correspondiente (la pantalla de consentimiento lo lista) y solo si están rellenados:

- Scope `profile`: `name` (el nombre del perfil o, si está vacío, el usuario), `preferred_username`, `locale`, `zoneinfo`.
- Scope `phone`: `phone_number`.
- **No salen como claims** la foto (`picture`) ni el cargo: la foto nunca se sirve como archivo y su tamaño no cabe en un token.

## Política de privacidad pública

El texto de la política y el contacto para ejercer derechos está en [POLITICA_PRIVACIDAD.md](POLITICA_PRIVACIDAD.md), listo para publicar en `construk.es/privacidad`. Falta solo que Cons confirme el correo de contacto y que lo revise quien lleve la parte legal.

## Atributos de las aplicaciones e invitaciones

Los atributos personalizados los fijan los administradores de cada aplicación sobre sus usuarios; se incluyen en la descarga de «mis datos» y se borran al eliminar la cuenta. Sus valores no se guardan en la auditoría. Las invitaciones guardan el correo invitado hasta un día después de caducar. Detalle en [ATRIBUTOS_E_INVITACIONES.md](ATRIBUTOS_E_INVITACIONES.md).
