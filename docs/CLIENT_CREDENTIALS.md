# Client Credentials para identidades de servicio

`client_credentials` implementa el grant de OAuth 2.0 para procesos que actúan como un cliente
confidencial. Es una capacidad OAuth adicional; no autentica a una persona ni crea una sesión OIDC.
Discovery la anuncia porque el servidor la admite en el token endpoint, pero el grant no produce
una autenticación de usuario.

## Configuración administrativa

Un administrador configura cada cliente desde su aplicación:

- `confidential: true` y un secreto aleatorio custodiado por el proceso que lo utiliza.
- `grantTypes` incluye explícitamente `client_credentials`.
- `scopes` contiene los permisos de máquina que ese cliente puede solicitar.
- Se asignan una o varias audiencias de la misma aplicación por
  `PUT /admin/apps/{appCode}/clients/{clientId}/audiences`, con los `audienceIds` autorizados.
- `accessTokenFormat` puede ser `OPAQUE`, `JWT` o `INHERIT`. La herencia es cliente → aplicación →
  configuración global.

Los clientes públicos y los clientes que no tengan habilitado expresamente el grant no pueden
emitir estos tokens. Los scopes ya son permisos de cliente: las APIs consumidoras deben traducirlos
a sus autoridades `SCOPE_...`; no se copian roles personales a una identidad de máquina.

## Solicitud

Se puede autenticar el cliente con `client_secret_basic` o `client_secret_post`. El ejemplo usa
Basic y elige una audiencia autorizada mediante el indicador de recurso:

```http
POST /token
Authorization: Basic <base64(client_id:client_secret)>
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&scope=orders.read&resource=orders-api
```

El parámetro `scope` debe aparecer una sola vez y contener al menos un scope ya permitido para el
cliente. Si se omite, el servidor responde `invalid_scope`; no hay un scope predeterminado. `openid`
y `offline_access` se rechazan: no hay usuario que autenticar ni consentimiento interactivo. Si el
cliente tiene una sola audiencia registrada, `resource` puede omitirse. Si tiene varias, debe señalar
exactamente una; una audiencia no asignada, ninguna audiencia configurada o una selección ambigua
produce `invalid_target`. Se admite un único `resource` por token.

`resource` selecciona aquí una audiencia ya asignada al cliente y puede ser un identificador interno.
Esta entrega no implementa por completo RFC 8707: no valida que el indicador sea URI absoluta y no
acepta varios parámetros `resource`. La formalización de indicadores para consumidores externos
queda en EXT-05.

El token endpoint rechaza parámetros OAuth repetidos en este grant. Los errores de cliente usan
`invalid_client`; un grant no habilitado devuelve `unauthorized_client`; scopes no permitidos
devuelven `invalid_scope`.

## Token emitido

La respuesta contiene `access_token`, `token_type=Bearer`, `expires_in` y el scope concedido. No
contiene `id_token` ni `refresh_token`. El sujeto (`sub`) es el `client_id`, no un `user_id`. Un JWT
usa `typ=at+jwt` y claims `iss`, `sub`, `aud`, `iat`, `exp`, `jti`, `client_id` y `scope`. No ejecuta
los personalizadores de claims orientados a usuario. Un token opaco tiene la misma identidad y
permisos al introspectarse.

Los dos formatos se guardan como digest. La introspección responde inactivo si el token caducó,
se revocó, perdió su grant, se retiró el scope o se desasignó la audiencia; también exige que el
cliente siga siendo confidencial. La respuesta no contiene `email`, claims de perfil ni roles
personales. UserInfo exige `SCOPE_openid`, que este grant no puede emitir.

El cliente propietario puede revocar su token mediante RFC 7009. Revocar el token de otro cliente
no produce una señal de existencia. La limpieza de registros caducados respeta el periodo de gracia
configurado por retención.

## Límite de revocación

Los consumidores que consultan introspección observan los cambios administrativos y la revocación
en la siguiente consulta; una caché del consumidor añade su propia demora. Los consumidores que
validan JWT localmente no consultan la base ni conocen una revocación inmediata: el token puede
seguir aceptándose hasta su `exp`. El techo global de vida JWT es 300 segundos por defecto.
Cuando se requiera revocación inmediata, el consumidor debe introspectar y limitar explícitamente
la duración de su caché.

`private_key_jwt` pertenece a EXT-02; emisión dinámica de claims de servicio también requiere
definir un contrato separado para que extensiones de usuario no se apliquen accidentalmente a
clientes máquina.
