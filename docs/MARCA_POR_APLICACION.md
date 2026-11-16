# Marca por aplicación en el inicio de sesión (P2.2)

Cada aplicación puede personalizar lo que ven sus usuarios al entrar desde cualquiera de sus clientes. Todo es opcional; lo que no se define usa el aspecto por defecto, que es la marca construk (símbolo `construk.svg` y paleta de `assets/auth.css`).

| Campo | Regla |
| --- | --- |
| Título | Texto de hasta 80 caracteres, sin caracteres de control. Sustituye al nombre de marca. |
| Color | `#rrggbb`. Sustituye al color de acento. |
| Mensaje | Texto de hasta 280 caracteres que se muestra encima del formulario. |
| Logo | PNG, JPEG o WebP en `data:` base64, hasta 64 KB. Se comprueba que los bytes coinciden con el tipo declarado. **No se admite SVG.** |

## Cómo funciona

- Lo configura solo la superadministración en el portal: aplicación › **Marca**. API: `GET/PUT /admin/superadmin/apps/{code}/branding` (auditado como `UPDATE_APP_BRANDING`). Vaciar un campo lo borra.
- La página de login pide `GET /login/branding?transaction_id=…`. El servidor lee el cliente de **esa transacción de login en la sesión** (nunca un parámetro libre) y devuelve únicamente la marca de su aplicación, así que nadie puede enumerar marcas de otras.
- El texto de los botones se pone claro u oscuro según la luminancia del color elegido, así que cualquier color de marca se lee en el tema claro y en el oscuro.
- El navegador aplica los textos con `textContent`, el color tras comprobar el formato y el logo tras comprobar el `data:` otra vez; la política CSP no cambia.
- Migración: `apps/auth-server/db/2026-11-07_branding.sql` (cuatro columnas en `oidc_app`; también en `schema.sql`).

## Correos

El correo con el código de inicio de sesión (MFA por correo) usa la marca de la aplicación que inició el login: el nombre (título) en el asunto y en la cabecera, y el color como franja superior. El cliente de origen se guarda en la sesión del flujo (`origin.client`) al empezar el login. El logo no se incrusta en los correos porque muchos clientes de correo bloquean imágenes `data:`. Los correos de verificación de dirección y de recuperación de contraseña son de la cuenta, no de una aplicación, y mantienen la marca de la plataforma.

## Idiomas

Las pantallas alojadas (login, MFA, cambio y recuperación de contraseña, consentimiento, invitación, dispositivo, passkeys y cierre de sesión) están escritas en español y tienen traducción al inglés en `assets/i18n.js`. El idioma se decide así, de más a menos prioritario:

1. La elección de la persona: `?lang=es|en` o el botón «English»/«Español» al pie; se recuerda en ese navegador.
2. El idioma por defecto de la aplicación (en su marca: automático, español o inglés). Se aplica al cargar la marca de la transacción de login y recarga la página una vez si difiere del que se estaba mostrando.
3. El idioma del navegador: español si es español (`es`, `es-ES`, `es-MX`…) y inglés en cualquier otro caso.

Solo se sustituyen textos que coinciden exactamente con el diccionario, así que los nombres de marca y los mensajes de la aplicación no se tocan. La columna es `branding_lang` (migración `2026-11-07_branding_lang.sql`, valores `es`/`en`/vacío) y viaja en exportar/importar. Para añadir un idioma o un texto nuevo se añade su entrada al diccionario (la clave es el texto en español). La pantalla de consentimiento ya usa la marca de la transacción (título, color y logo). Los tests e2e fijan el navegador en `es-ES` porque comprueban los textos en español.

## Pendiente

Textos de marca (título y mensaje) distintos por idioma: hoy se escriben en el idioma que quiera la aplicación.

## Exportar e importar

La exportación de configuración incluye `branding` (título, color, mensaje y logo) de cada aplicación que lo tenga. Al importar, un documento sin `branding` deja la marca como está; con `branding` se valida igual que en el panel y se informa como acción `MARCA` (`CREAR`/`ACTUALIZAR`/`SIN_CAMBIOS`).
