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
| Identificador de sesión (`sid`) de cada inicio de sesión completo | Cruzar un acceso con lo que anota la aplicación con esa sesión | Interés legítimo (seguridad y defensa jurídica) | Se vacía con la IP (**180 días**) |
| **Apartado de cuentas borradas** (AR-8, apagado por defecto): identificador, usuario, nombre, último correo, quién y cuándo la borró, y sus accesos (IP, navegador, aplicación, `sid`) | Defender los intereses de la organización ante una reclamación o un daño | Art. 17.3.e RGPD (formulación, ejercicio o defensa de reclamaciones); interés legítimo (art. 6.1.f, considerando 49) | El que fije la aplicación (**365 días** por defecto, entre 30 y 3650) o, si hay un incidente, hasta que se libere su retención |

No se guarda la IP de tokens ni de llamadas a las APIs, y las IP no salen del servidor (no hay analítica ni terceros).

## Quién puede ver qué

- La IP y el navegador de los accesos **solo los ve un superadministrador** (Usuarios → Historial de accesos). Cada consulta queda en la auditoría como `VIEW_LOGIN_HISTORY`.
- Los datos personales y la foto los edita **solo la propia persona**; un superadministrador puede leerlos.
- El resto de administradores no ve ninguno de estos datos, salvo el **apartado de cuentas borradas** de las aplicaciones que administran (abajo).
- El apartado de cuentas borradas lo ve **quien administra la aplicación** que lo conserva (portal › Aplicaciones › «Bajas y rastro», o su cliente de máquina con el scope `users.trail`), y solo su parte: su fila y los accesos por los clientes de esa aplicación. Un superadministrador lo ve todo con el código `GLOBAL`. Listar, abrir una ficha y exportar quedan en la auditoría (`TRAIL_LIST`, `TRAIL_VIEW`, `TRAIL_EXPORT` con la huella), que es de solo añadir.

## Derechos de las personas

Desde **Mi perfil → Privacidad** cada persona puede:

- **Acceso y portabilidad:** «Descargar mis datos» genera un JSON con la cuenta, los datos personales, los roles, los permisos dados, los accesos de los últimos 180 días (los 200 más recientes; el archivo indica si se ha recortado) y los registros de actividad sobre su cuenta. Un superadministrador puede obtener la misma copia (`GET /admin/user/{id}/data-export`).
- **Rectificación:** edita sus datos personales y su correo desde el propio perfil.
- **Supresión:** «Eliminar mi cuenta» (necesita haber iniciado sesión hace menos de cinco minutos). Cierra todas las sesiones, borra datos personales, foto, factores, permisos, roles, historial de contraseñas y subjects por aplicación, y **anonimiza** la cuenta (usuario `eliminado-xxxxxxxx`, sin correo, desactivada). La fila se conserva para que la auditoría y los tokens caducados sigan apuntando a un identificador opaco que ya no lleva a una persona. No se puede eliminar una cuenta con rol de administración: primero hay que quitárselo.
- **Limitación del plazo:** los accesos con IP se conservan hasta cumplir 180 días aunque se elimine la cuenta, porque son los que sirven para defender derechos (art. 17.3.e RGPD). La limpieza es automática (ver abajo).
- **Información previa (D-166 de Residencia):** antes de confirmar, «Eliminar mi cuenta» dice si alguna aplicación conserva el rastro y durante cuántos días (`GET /admin/user/{id}/erasure-preview`), o si el borrado será una petición.

## Borrado con rastro conservado (AR-8)

Pedido por Residencia (D-166) tras el borrado del 04/12/2026: una cuenta que se borra a sí misma no debe dejar a la organización sin forma de saber quién era ni desde dónde entró. **Todo está apagado por defecto**: sin activarlo, el borrado es el de siempre.

1. **Al borrar una cuenta** (la propia persona o la superadministración), antes de anonimizarla se aparta, en tablas propias, su identificación mínima (identificador, usuario, nombre, último correo, si la borró ella o la administración) y sus accesos aún guardados: inicios de sesión completos con su `sid` y pasos de contraseña o segundo factor, con IP, navegador, cliente y aplicación. Se aparta solo si lo pide alguna de estas fuentes:
   - la **política de borrado de una aplicación vinculada** («Conservar el rastro», con plazo propio o el global): guarda su fila y **solo los accesos por sus clientes**;
   - la **copia global** (`IDENTITY_ERASURE_TRAIL_ENABLED=true`): guarda todo, visible solo para la superadministración;
   - una **retención por incidente** activa sobre la persona (abajo).
2. **Plazos:** cada parte se borra sola al vencer: la de cada aplicación a los días de su política (o `IDENTITY_ERASURE_TRAIL_RETENTION`, `P365D` por defecto); la identificación cuando ya no la conserva ninguna parte. Son valores prudentes por defecto, **no plazos legales**: los fija la gestoría o el asesor de protección de datos de cada organización (Q-106 de Residencia) y se alinean con los de la aplicación.
3. **Retención por incidente:** quien administra la aplicación marca a una persona (o solo los hechos entre dos fechas) como **retenida, con su motivo**. Mientras no se libere (también con motivo), la retención no borra sus intentos de acceso, la IP, el navegador y el `sid` de sus inicios, su registro de actividad ni su parte del apartado; y si se borra la cuenta, se aparta aunque la política esté apagada. Sirve también para una cuenta ya borrada cuyos accesos siguen dentro de los 180 días (p. ej. la borrada el 04/12/2026: sus accesos más recientes vencen hacia el 02/06/2027; la identificación ya no se puede recuperar). Retener y liberar exigen un inicio de sesión reciente y quedan en la auditoría (`TRAIL_HOLD`, `TRAIL_RELEASE`). Solo con una retención activa puede quien administra la aplicación ver los accesos de una persona viva (o borrada sin apartado), y solo los de sus clientes; sin ella siguen siendo cosa de la superadministración.
4. **Exportación con fecha y huella:** `GET /admin/apps/{app}/trail/{userId}/export` (o `/provision/...` por máquina) devuelve `{algorithm, sha256, generated, content}`: `content` es el texto JSON exacto con la fecha de generación, quién exporta, la identificación, los accesos y las retenciones, y `sha256` es su resumen en UTF-8 (también en la cabecera `X-Trail-SHA256` y en la auditoría). Para comprobarla: calcular el SHA-256 de `content` y compararlo con el anotado en la auditoría. El portal descarga por partes de 100 accesos (su proxy admite 64 KiB por respuesta) y las guarda juntas en un fichero, cada una con su huella.
5. **Aviso a las aplicaciones:** el borrado envía `user.deleted` a las aplicaciones vinculadas con webhook activo, ahora con `origin` (`self` o `admin`); ver [EVENTOS_DE_USUARIO.md](EVENTOS_DE_USUARIO.md).
6. **«Eliminar mi cuenta» como petición (decisión de Cons, DA-50):** una aplicación puede activar en su política que, en las cuentas vinculadas a ella, «Eliminar mi cuenta» **no borre** sino que anote una **petición** a su administración (evento `user.erasure_requested`, lista en «Bajas y rastro»). La administración la atiende (bloquea o pide el borrado) o la descarta; si la superadministración borra la cuenta, la petición queda atendida. La persona ve «Tu petición se ha enviado». La organización sigue obligada a responder a la supresión en el plazo legal.

Política por aplicación: `GET /admin/apps/{app}/erasure-policy` (quien administra) y `PUT` (solo superadministración, con inicio reciente) con `{"keepTrail":true,"trailDays":365,"selfEraseMode":"ERASE"|"REQUEST"}`. Fuera de alcance aquí: el DNI y lo que hizo la persona dentro de la aplicación (lo guarda la aplicación, D-166 punto 3).

## Limpieza automática

El trabajo de retención (cada 15 minutos, ver `docs/OPERATIONS.md`) borra los intentos de acceso a los 180 días y, en los accesos correctos, **vacía la IP, el navegador y el `sid`** pasado ese plazo conservando solo las huellas. La auditoría se borra al año. Los plazos se ajustan con las propiedades de retención. Lo cubierto por una retención por incidente activa no se borra hasta liberarla; el apartado de cuentas borradas se borra al vencer sus plazos, y las retenciones liberadas y las peticiones resueltas, con el plazo de la auditoría.

## Uso para acciones legales

Para identificar de dónde se conectó una cuenta hace falta la **IP con su fecha y hora exactas**, que están en el historial (hora en UTC en la base de datos). Con eso, un juzgado puede pedir a la operadora quién tenía esa IP en ese momento. Conviene exportar las evidencias antes de que venzan los 180 días y guardarlas aparte con el motivo de la conservación; con AR-8, la **retención por incidente** evita que venzan y la exportación lleva fecha y huella.

## Seguridad de estos datos

- Acceso restringido a superadministradores (y, para el apartado de cuentas borradas, a quien administra la aplicación que lo conserva), con auditoría de cada consulta de IP.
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
