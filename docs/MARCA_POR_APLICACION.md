# Marca por aplicación en el inicio de sesión (P2.2)

Cada aplicación puede personalizar lo que ven sus usuarios al entrar desde cualquiera de sus clientes. Todo es opcional; lo que no se define usa el aspecto por defecto, que es la marca construk (símbolo `construk.svg` y paleta de `assets/auth.css`).

| Campo | Regla |
| --- | --- |
| Título | Texto de hasta 80 caracteres, sin caracteres de control. Sustituye al nombre de marca. |
| Color | `#rrggbb`. Sustituye al color de acento. |
| Mensaje | Texto de hasta 280 caracteres que se muestra encima del formulario. |
| Logo | PNG, JPEG o WebP en `data:` base64, hasta 64 KB. Se comprueba que los bytes coinciden con el tipo declarado. **No se admite SVG.** |
| Textos por idioma | Título y mensaje propios para `es` y `en`, con las mismas reglas. Cada uno, si existe, sustituye al título o al mensaje común cuando la pantalla está en ese idioma. |
| Paleta | Colores `#rrggbb` para el tema claro (`light`) y el oscuro (`dark`): franja del logo, fondos, bordes, botones y enlaces. Ver «Paleta y pie». |
| Pie | Texto de hasta 80 caracteres, sin caracteres de control, que sustituye al «© …» del pie (por ejemplo «© 2026 Acme»). |

## Cómo funciona

- Lo configura solo la superadministración en el portal: aplicación › **Marca**. API: `GET/PUT /admin/superadmin/apps/{code}/branding` (auditado como `UPDATE_APP_BRANDING`). Vaciar un campo lo borra.
- La página de login pide `GET /login/branding?transaction_id=…`. El servidor lee el cliente de **esa transacción de login en la sesión** (nunca un parámetro libre) y devuelve únicamente la marca de su aplicación, así que nadie puede enumerar marcas de otras.
- Las páginas de cierre de sesión («Cerrar sesión» en `GET /logout` y «Sesión cerrada» en `logged-out.html`) llevan la misma marca **solo si la aplicación envía `id_token_hint`**: el servidor valida ese token y guarda su cliente en la sesión del navegador; las páginas piden `GET /logout/branding`, que devuelve la marca de esa aplicación (o nada). Un `client_id` sin `id_token_hint` no prueba nada y no muestra marca. Tras cerrar sesión, la marca de «Sesión cerrada» viaja en una sesión nueva de 5 minutos que no contiene nada más. En estas páginas no se muestra el mensaje de marca (es un texto pensado para el login).
- El logo de la aplicación también sustituye al icono de la pestaña (favicon) en esas páginas.
- Para que no se vea un instante el aspecto por defecto, las páginas que pueden llevar marca (las de una transacción de login y las de cierre de sesión) quedan en blanco hasta que `branding.js` la aplica (`assets/brand-wait.js`, cargado en la cabecera). Si la marca tarda más de 3 s o falla, la página se muestra con el aspecto por defecto; sin JavaScript se muestra siempre.
- El texto de los botones se pone claro u oscuro según la luminancia del color elegido. Si el color no llega a 3:1 frente al fondo de la página (por ejemplo, un azul marino en el tema oscuro), la página lo aclara (o lo oscurece en el tema claro) lo justo para llegar, así que cualquier color de marca se lee en los dos temas. Los enlaces conservan el color por defecto si el de marca no llega a 4,5:1.
- El logo se ve a 28 × 28 px sobre la franja oscura superior, junto al título: conviene un icono cuadrado (96 × 96 px basta para pantallas de alta densidad), no un logotipo con texto.
- El navegador aplica los textos con `textContent`, el color tras comprobar el formato y el logo tras comprobar el `data:` otra vez; la política CSP no cambia.
- Migración: `apps/auth-server/db/2026-11-07_branding.sql` (cuatro columnas en `oidc_app`; también en `schema.sql`).

## Paleta y pie

Para que el login se parezca a la aplicación, además del color se puede dar una paleta por tema. Cada clave sustituye una variable de `assets/auth.css`; lo que no se da conserva el aspecto por defecto de ese tema.

| Clave | Variable | Dónde se ve | Se aplica si… |
| --- | --- | --- | --- |
| `band` | `--brand-band` | Franja del logo y el título | El texto blanco de la franja llega a 4,5:1 |
| `background` | `--bg` | Fondo de la página | El texto y el texto secundario llegan a 4,5:1 |
| `surface` | `--surface` | Fondo del formulario | Ídem |
| `surfaceAlt` | `--surface-2` | Pie, avisos y mensaje de la marca | Ídem |
| `border`, `borderStrong` | `--border`, `--border-strong` | Separadores y bordes de los campos | Siempre |
| `accent` | `--accent` | Botones, foco y acentos (sustituye al color común en ese tema) | Se ajusta hasta 3:1 frente al formulario, como el color común |
| `accentHover` | `--accent-hover` | Botones al pasar el ratón | Llega a 3:1 frente al formulario; si no, el de `accent` |
| `accentSoft` | `--accent-soft` | Fondo suave con texto del acento | El acento llega a 4,5:1 sobre él |
| `link` | `--link` | Enlaces | Llega a 4,5:1 sobre el formulario y sobre el pie |

- La página usa la paleta del tema del sistema y la vuelve a aplicar si la persona cambia de tema con la página abierta. Si la aplicación no da paleta ni color, nada cambia.
- Un color que dejaría el texto ilegible se descarta en el navegador: la página sigue siendo legible aunque la paleta esté mal elegida. Los colores se aplican como variables CSS después de comprobar el formato; la CSP no cambia.
- API: `palette` es `{ "light": { "band": "#2b230d", … }, "dark": { … } }` y `footer` un texto. Igual que `texts`: un `PUT` sin ellos los deja como están; `palette: {}` y `footer: ""` los borran. Otros temas, otras claves o valores que no sean `#rrggbb` se rechazan con `400`.
- Portal: aplicación › **Marca**, «Pie de página» y «Colores del tema claro/oscuro».
- Columnas `branding_palette` (JSON validado) y `branding_footer` (migración aditiva `2026-12-08_branding_palette.sql`). Tras un rollback (`volver`), la versión anterior no las ve ni las toca.

## Marcas de entidad (P2.30)

Una aplicación que sirve a varias entidades (AFORIA: un club, una cofradía o una asociación en cada
dominio propio) puede tener, además de su marca, **una marca por entidad**. La registra la propia
aplicación por máquina (scope `brands.write`, [API](ADMINISTRACION_POR_MAQUINAS.md#marcas-de-entidad-en-el-login-p230)):
un nombre corto (`slug`), de 1 a 10 dominios y los mismos campos que la marca de la aplicación
(título, color, mensaje, logo, textos por idioma, paleta y pie), con las mismas reglas.

- **Cómo se elige:** por el dominio de la `redirect_uri` de la transacción de login. Esa dirección ya
  la comprobó `/authorize` contra las redirecciones exactas del cliente, así que nadie puede pedir
  la marca de otra entidad con un parámetro: para ver la marca del club A hay que volver al dominio
  del club A, que es quien recibe el código. Solo cuentan las marcas de la aplicación del cliente;
  la de otra aplicación con el mismo dominio no se mira nunca.
- **Qué se ve:** cada campo que da la entidad sustituye al de la aplicación; lo que no da, se hereda
  (por ejemplo, el idioma por defecto). Si la entidad da título, mensaje o textos, los textos por
  idioma de la aplicación no se usan (si no, un título de la aplicación en español taparía el de la
  entidad). Si da color o paleta, la paleta de la aplicación no se usa. El contraste lo sigue
  garantizando la página igual que con la marca de la aplicación (3:1 y 4,5:1 en claro y oscuro).
- **Dónde:** login y consentimiento (las páginas que piden `GET /login/branding`). El cierre de
  sesión y el correo del código siguen con la marca de la aplicación (límite conocido).
- **Apagado por defecto:** sin marcas registradas, el login es exactamente el de antes. El portal
  aún no las muestra; se ven y cambian por la API.
- Tablas `oidc_app_brand` y `oidc_app_brand_host` (migración aditiva
  `2026-12-09_marcas_por_entidad.sql`; un dominio es único dentro de la aplicación). Tras un
  rollback (`volver`) la versión anterior no las usa y el login vuelve a la marca de la aplicación.
  No viajan en exportar/importar: son datos de la aplicación, como sus personas.

## Correos

El correo con el código de inicio de sesión (MFA por correo) usa la marca de la aplicación que inició el login: el nombre (título) en el asunto y en la cabecera, y el color como franja superior. El cliente de origen se guarda en la sesión del flujo (`origin.client`) al empezar el login. El logo no se incrusta en los correos porque muchos clientes de correo bloquean imágenes `data:`. Los correos de verificación de dirección y de recuperación de contraseña son de la cuenta, no de una aplicación, y mantienen la marca de la plataforma.

## Idiomas

Las pantallas alojadas (login, MFA, cambio y recuperación de contraseña, consentimiento, invitación, dispositivo, passkeys y cierre de sesión) están escritas en español y tienen traducción al inglés en `assets/i18n.js`. El idioma se decide así, de más a menos prioritario:

1. La elección de la persona: `?lang=es|en` o el botón «English»/«Español» al pie; se recuerda en ese navegador.
2. El idioma por defecto de la aplicación (en su marca: automático, español o inglés). Se aplica al cargar la marca de la transacción de login y recarga la página una vez si difiere del que se estaba mostrando.
3. El idioma del navegador: español si es español (`es`, `es-ES`, `es-MX`…) y inglés en cualquier otro caso.

Solo se sustituyen textos que coinciden exactamente con el diccionario, así que los nombres de marca y los mensajes de la aplicación no se tocan. La columna es `branding_lang` (migración `2026-11-07_branding_lang.sql`, valores `es`/`en`/vacío) y viaja en exportar/importar. Para añadir un idioma o un texto nuevo se añade su entrada al diccionario (la clave es el texto en español). La pantalla de consentimiento ya usa la marca de la transacción (título, color y logo). Los tests e2e fijan el navegador en `es-ES` porque comprueban los textos en español.

## Textos por idioma

El título y el mensaje comunes valen para cualquier idioma. Si la aplicación necesita otro texto en un idioma, lo escribe en «Textos por idioma» (portal) o en `texts` (API y exportación):

```json
{ "title": "Tienda", "message": "Entra con tu cuenta",
  "texts": { "en": { "title": "Shop", "message": "Sign in with your account" } } }
```

- Solo `es` y `en`; otro idioma se rechaza con `400`. Un idioma o campo vacío no se guarda y se usa el texto común.
- La página elige el texto del idioma en que se muestra (el que decide el apartado «Idiomas») y, si no hay, el común. Se aplica igual con `textContent`.
- `GET /login/branding` y `GET …/branding` devuelven `texts` solo con los idiomas que tienen algo. Un `PUT` sin `texts` los deja como están (compatible con quien no los conoce); con `texts: {}` se borran. El portal siempre los envía.
- Correos: en los bilingües (invitación y registro abierto) la parte española usa el título en español y la inglesa el título en inglés; el correo del código (solo en español) usa el título en español. Si no hay título del idioma, el común.
- Columnas `branding_title_es`, `branding_title_en`, `branding_message_es` y `branding_message_en` (migración aditiva `2026-11-26_branding_texts.sql`). Tras un rollback (`volver`), la versión anterior no ve ni toca estas columnas: si se cambia la marca con ella, los textos por idioma guardados vuelven a mandar al reactivar la versión nueva; revísalos entonces. Desactivarlo es dejarlas vacías: el comportamiento es el de antes.

## Exportar e importar

La exportación de configuración incluye `branding` (título, color, mensaje, logo, idioma, `texts`, `palette` y `footer`) de cada aplicación que lo tenga. Al importar, un documento sin `branding` deja la marca como está; con `branding` se valida igual que en el panel y se informa como acción `MARCA` (`CREAR`/`ACTUALIZAR`/`SIN_CAMBIOS`). Dentro de `branding`, un documento sin `texts` (los anteriores a esta función) deja los textos por idioma como están; con `texts`, aunque sea `{}`, se sustituyen. Lo mismo con `palette` y `footer` (los documentos anteriores no los tienen y los dejan como están). La exportación siempre escribe `texts`, `palette` y `footer` (vacíos si no hay) para que importarla reproduzca la marca exacta.

## Ejemplo: STARGOLD

`config/apps/marketplace.json` lleva la marca de la aplicación STARGOLD tomada de su propio frontend (`frontend/src/styles/tokens.css` y `public/icons` del repositorio `stargold`): título «STARGOLD», color `#8a6d1d`, la estrella dorada sin fondo (PNG de 96 px), la paleta clara y oscura de su auth-server de desarrollo (`infra/dev/auth-server/marca/marca.css` del repositorio `stargold`), pie «© 2026 STARGOLD» e idioma por defecto español. La tipografía no es configurable por aplicación: las pantallas alojadas usan siempre IBM Plex Sans.
