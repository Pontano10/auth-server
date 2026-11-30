# Intercambio de tokens (RFC 8693)

Sirve para que una aplicación que ya tiene el token de una persona lo cambie por otro **más limitado
y dirigido a otra API suya**, sin volver a pedir inicio de sesión. Es un perfil deliberadamente
estrecho; todo lo que queda fuera se rechaza.

## Cómo se activa

1. El cliente debe ser **confidencial** (con secreto o `private_key_jwt`).
2. En el portal, Apps > aplicación > Clientes > Permisos: marcar el grant type
   `urn:ietf:params:oauth:grant-type:token-exchange` (viene explicado en la propia pantalla).
3. Las **audiencias del cliente** son la lista de destinos permitidos: solo se puede pedir un token
   para una audiencia que el cliente ya tenga asignada.

Por defecto ningún cliente lo tiene.

## Petición

`POST /token` con `application/x-www-form-urlencoded` y la autenticación normal del cliente:

| Parámetro | Valor |
| --- | --- |
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | el access token (JWT u opaco) que emitió este servidor a **este mismo cliente** |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `resource` o `audience` | audiencia de destino (obligatoria; si se envían las dos deben coincidir) |
| `scope` | opcional; subconjunto de los scopes del token original. Sin él, todos los permitidos |
| `requested_token_type` | opcional; solo `urn:ietf:params:oauth:token-type:access_token` |

Respuesta: `access_token`, `issued_token_type`, `token_type` (`Bearer`), `expires_in` y `scope`.

## Qué garantiza

- El token nuevo pertenece a **la misma concesión** que el original: si la persona o un administrador
  revoca la sesión o la concesión, cambia la contraseña o se desactiva la cuenta, el token
  intercambiado deja de valer también (la introspección lo da por inactivo).
- **Nunca dura más** que el token original (se recorta a lo que le quede) ni más que el límite del
  cliente.
- **Nunca gana permisos**: los scopes salen de los del token original, de los permitidos hoy al
  cliente y sin `openid` ni `offline_access`.
- **Conserva el grupo activo** (`group:<código>`, [multigrupo](MULTIGRUPO.md)): el token nuevo lleva el
  mismo grupo, también en clientes `SWITCH`/`CHOOSE` donde ese scope no figura en su lista. Pedir
  el intercambio sin él (lo que daría todos los grupos) o con otro grupo devuelve `invalid_scope`;
  para cambiar de grupo se renueva el token original, y si un administrador quitó el scope del
  cliente, el intercambio se rechaza en lugar de ampliar.
- No emite refresh token ni ID token, y no se puede encadenar para alargar la vida.
- Un token de **otro cliente** no sirve (`invalid_grant`); la delegación entre clientes distintos
  (un servicio que actúa por otro) no forma parte de este perfil.
- Las extensiones del token (roles y atributos de la aplicación de destino) se calculan para la
  audiencia pedida, igual que en un token normal.

## Errores

`unauthorized_client` (grant no activado), `invalid_client` (cliente público o credenciales),
`invalid_request` (tipos de token no admitidos, `resource` y `audience` distintos),
`invalid_target` (sin destino o destino no asignado al cliente), `invalid_scope`,
`invalid_grant` (token desconocido, caducado, revocado, de otro cliente, o persona desactivada o con
la seguridad de cuenta incumplida).
