# Perfil de la persona desde la aplicación (P2.27)

Una aplicación puede ofrecer su propia pantalla «Mi perfil» sin mandar a la persona al portal de
Auth Server para lo cotidiano. Decisión de Cons (28-11-2026): **datos por API, seguridad en páginas
de Auth Server con vuelta a la aplicación**. Apagado por defecto: sin el scope `account` en el
cliente no cambia nada.

| Qué | Cómo | Por qué |
| --- | --- | --- |
| Nombre completo, teléfono, cargo, idioma, zona horaria, foto | API de cuenta | Datos de la persona, sin riesgo para la cuenta |
| Sesiones de navegador (ver y cerrar) | API de cuenta | La persona decide; cerrar solo resta acceso |
| Permisos dados a **esta** aplicación (ver y retirar) | API de cuenta | Los de otras aplicaciones no se muestran (minimización) |
| Contraseña, correo, MFA, passkeys, copia y borrado de la cuenta, permisos de otras apps | Acción de cuenta → portal con vuelta | Las passkeys solo funcionan en el dominio de Auth Server, y así una aplicación con un fallo no puede tocar la seguridad de la cuenta |

## Configuración (una vez, por un administrador)

1. En la aplicación, crear la audiencia `auth-server-account:<CÓDIGO_APP>` (el prefijo es
   `oidc.account-audience`; está reservado: ninguna aplicación puede usar el de otra, `422`).
2. Al cliente que usa la persona (por ejemplo el backend web), añadir el scope `account` y pedirlo
   al iniciar sesión.
3. Para llamar a la API, ese backend (cliente **confidencial**) cambia el token de la persona por
   uno dirigido a la API de cuenta con [Token Exchange](TOKEN_EXCHANGE.md): grant
   `token-exchange` y la audiencia del paso 1 asignada al cliente.

```http
POST /token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<access token de la persona>
subject_token_type=urn:ietf:params:oauth:token-type:access_token
resource=auth-server-account:MI_APP
scope=account
```

El token resultante vale lo que le quede al original y se revoca con la misma concesión.

Con dos audiencias asignadas (la de su API y la de cuenta), el cliente debe elegir la de su API al
iniciar sesión con `resource=<URI de su API>` (perfil RFC 8707 de recurso único); si no, `/token`
responde `invalid_target`. Una aplicación sin API propia puede pedir directamente
`resource=auth-server-account:MI_APP` al iniciar sesión y usar ese token sin intercambio.

## API de cuenta

Desde Java, `AccountApiClient` del SDK ([auth-rs-lib](../libs/auth-rs-lib/README.md#perfil-de-la-persona-desde-la-aplicación)) hace el intercambio y las llamadas.

```http
GET    /account/v1/profile                    → {username, email, emailVerified, displayName, phone, jobTitle, locale, timeZone, hasPhoto, updatedAt}
PUT    /account/v1/profile                    {displayName?, phone?, jobTitle?, locale?, timeZone?}  (sustituye el perfil: omitido o vacío = borrar; sin el scope `phone`, el teléfono se conserva)
GET    /account/v1/photo                      → {contentType, data(base64)}
PUT    /account/v1/photo                      {data(base64)}  PNG, JPEG o WebP hasta 40 KiB
DELETE /account/v1/photo
GET    /account/v1/sessions?page=0&size=20    → sesiones de navegador (`current` marca la del token)
POST   /account/v1/sessions/{id}/revoke       → 204
GET    /account/v1/consents                   → permisos dados a clientes de esta aplicación
DELETE /account/v1/consents/{clientId}        → 204; de otra aplicación, 404
Authorization: Bearer <token de cuenta>
```

**Cada dato de contacto, con su permiso** (decisión de Cons del 28-11-2026, DA-33): `account` da
acceso al perfil, pero el correo y el teléfono solo salen si el token lleva además su scope.

| Dato | Scope necesario además de `account` | Sin él |
|---|---|---|
| `email`, `emailVerified` | `email` | llegan a `null` |
| `phone` (leer y cambiar) | `phone` | llega a `null`; enviarlo en el `PUT` da `403 insufficient_scope` con `WWW-Authenticate: Bearer error="insufficient_scope", scope="phone"` (RFC 6750 §3.1); omitirlo **conserva** el número guardado |
| Resto (`username`, nombre, cargo, idioma, zona, foto) | ninguno | — |

El cliente debe tener esos scopes permitidos y pedirlos al iniciar sesión, igual que para los
claims del token de identidad. Una aplicación que ya leía correo o teléfono con solo `account`
debe añadir `email`/`phone` a su petición.

Garantías:

- **Solo el token de una persona**, con scope `account`, audiencia de cuenta de la aplicación de
  **su propio cliente** y sujeto distinto del cliente. Un token de máquina, del portal, de otra
  aplicación o sin el scope da `401`/`403`. La persona sale del token (también con sujetos
  *pairwise*), nunca de la URL: no hay forma de pedir datos de otra.
- Las mismas reglas y auditoría que en el portal (`UPDATE_PERSONAL_DATA`, `UPDATE_PHOTO`,
  `REVOKE_OP_SESSION`…), con el cliente como origen.
- Sin cookies ni CORS: la llama el backend, no el navegador.
- **DPoP:** si el cliente tiene «Exigir DPoP», el token de cuenta que obtiene por intercambio queda
  ligado a su clave y se usa con `Authorization: DPoP <token>` y una prueba nueva por petición
  (`htu` = dirección pública del emisor + ruta). Prueba repetida, de otra clave o ausente: `401`.
  Sin el ajuste, todo sigue igual con `Bearer`.

## Acciones de cuenta (páginas de Auth Server con vuelta)

```
GET /account/actions/{acción}?client_id=<cliente>&return_to=<URL de vuelta>
```

| Acción | Sección del perfil |
| --- | --- |
| `password`, `mfa` | Seguridad |
| `passkeys` | Passkeys |
| `email` | Correo |
| `profile` | Datos personales |
| `sessions` | Sesiones |
| `consents` | Consentimientos |
| `privacy` | Privacidad (copia y borrado) |

- `return_to` debe ser `https` (o `http` en `localhost`) y tener **el mismo origen** que una de las
  redirecciones o vueltas tras cerrar sesión registradas del cliente, y el cliente debe tener el
  scope `account`. Si no, `400` y no se redirige a ningún sitio (sin redirección abierta).
- Auth Server lleva a la persona a esa sección del portal. Si no tiene sesión, el portal abre el
  inicio de sesión directamente y, al terminar, la sección pedida.
- El portal vuelve a comprobar la dirección con el servidor (`GET
  /admin/user/{id}/return-target`, solo la propia persona) y muestra un aviso con el nombre, el
  logo y el color de la [marca de la aplicación](MARCA_POR_APLICACION.md) y el botón «Volver a …».
- El step-up, el MFA y las passkeys funcionan igual que siempre, porque ocurren en Auth Server.

## Para cada consumidor

- **Gestión, Residencia, STARGOLD, AFORIA:** activar `account` en el cliente web, añadir el grant de
  intercambio y la audiencia de cuenta, y enlazar desde su pantalla de perfil a
  `/account/actions/password` y `/account/actions/mfa` con `return_to` a esa pantalla.
- Una aplicación nativa vuelve por una dirección `https` de su dominio (enlace universal), no por un
  esquema propio.

## Pendiente

- Ayudante en el SDK (`auth-rs-lib`) para el intercambio y las llamadas.
- Prueba de navegador del recorrido completo (acción → login → sección → volver).

Pruebas: `AccountApiTest`, `AccountApiFlowTest` (intercambio real de tokens), `ConfigTransferApiTest#noAppCanCreate…`, y en el portal
`user-self-page.component.spec.ts` y `login-next.spec.ts`.
