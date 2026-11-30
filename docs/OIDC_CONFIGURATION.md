# Configuración OIDC y formatos de access token

Actualizado el 29 de octubre de 2026. El [informe del 8 de octubre](history/OIDC_HARDENING_2026-10-08.md) conserva la comparación y pruebas de aquella revisión; no representa por sí solo el estado actual. Las regresiones OIDC actuales incluyen `OidcComplianceTest`, `OidcRobustnessTest` y las suites de sesión/concesión. El [ADR 0002](adr/0002-persistencia-sesiones-concesiones.md) documenta la persistencia; el [ADR 0018](adr/0018-bff-portal-sesion-rp.md) describe el RP BFF vigente del portal.

## Formato de token

La prioridad es **cliente → aplicación → configuración global**. Los campos de aplicación y cliente aceptan `INHERIT`, `OPAQUE` y `JWT`. El valor global admite `OPAQUE` o `JWT`; por defecto es `OPAQUE`.

```yaml
oidc:
  access-token-format: OPAQUE
  provisioning-clients: datisa-loader
```

También se puede usar `OIDC_ACCESS_TOKEN_FORMAT=JWT`. `OIDC_PROVISIONING_CLIENTS` admite una lista de IDs separados por comas; cada cliente queda limitado a su propia aplicación. Una lista vacía deshabilita la provisión por clientes. El superadministrador conserva su autorización administrativa.

La API de administración incorpora `accessTokenFormat` en las peticiones y respuestas existentes:

```json
{"name":"Mi aplicación","description":"API interna","accessTokenFormat":"JWT"}
```

Para cambiar un cliente mediante `PUT /admin/clients/{clientId}`:

```json
{"accessTokenFormat":"OPAQUE"}
```

`INHERIT` restaura la herencia. Omitir el campo en una actualización conserva el valor almacenado. En altas, omitirlo equivale a `INHERIT`. El portal `portal-admin` permite elegir el formato en los formularios de aplicación y cliente. Se comprueba el valor persistido al volver a abrir el cliente; la aplicación permite restaurar la herencia global.

La política se resuelve en cada emisión, incluido refresh. Un cambio afecta a los tokens siguientes; no transforma ni invalida automáticamente los ya emitidos. Los ID tokens siempre son JWT firmados y tienen `aud=client_id`. Los refresh tokens siguen siendo credenciales opacas rotatorias.

Desde BAS-04, un JWT de acceso dura el mínimo entre `accessTokenTtl` del cliente y `oidc.jwt-access-token-max-lifetime-seconds` (entorno `OIDC_JWT_ACCESS_TOKEN_MAX_LIFETIME_SECONDS`): **300 segundos por defecto**, configurable entre 60 y 3.600. El límite no se puede desactivar; un TTL de cliente más corto se conserva. OPAQUE mantiene su TTL de cliente. La respuesta `expires_in`, la expiración persistida y `exp` del JWT usan el mismo valor efectivo, tanto en Code como en refresh. No cambian el TTL del ID token ni la fecha absoluta del refresh. Reducir el techo no modifica JWT anteriores.

| Access token | Uso y límites |
| --- | --- |
| OPAQUE | La API consulta introspección. Revocación, cambios de roles y bloqueo se observan en esa consulta; una caché del consumidor introduce su propio retraso |
| JWT | JWT firmado con `typ=at+jwt`, issuer, sujeto, audiencia de recurso, client_id, iat, exp, jti y scope. Puede verificarse con JWKS sin consultar el servidor |

Ambos formatos funcionan con introspección, UserInfo y revocación. En base de datos se almacena el digest del access token, también cuando es JWT. La emisión usa el perfil de claims de [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html).

Un resource server que valida JWT localmente debe comprobar firma/algoritmo, issuer, audiencia exacta, expiración y tipo `at+jwt`; no debe aceptar ID tokens como bearer. **La validación local no consulta revocaciones ni cambios posteriores de roles**: para efecto inmediato debe introspectar ambos formatos, o añadir un mecanismo de revocación y caché cuya latencia esté definida. Elegir TTL coherente con ese límite. `auth-rs-lib` conserva su función de políticas dinámicas; la configuración bearer/audiencia sigue siendo responsabilidad del consumidor.

## Personalización y audiencias

`TokenPolicy` resuelve la herencia y la vida efectiva. Un bean que implemente `AccessTokenClaimsCustomizer` puede añadir claims al JWT de acceso. El generador rechaza intentos de reemplazar los claims protegidos del protocolo, incluyendo identidad, audiencia, caducidad, scopes, binding `cnf`, evidencia `auth_time`/`amr`/`acr`, `sid` y verificación de correo. También rechaza nombres vacíos/nulos, valores nulos y **claims duplicados entre extensiones**, incluyendo el namespace de autorización integrado. Una colisión aborta la emisión; el orden de beans no decide quién sobrescribe permisos. OPAQUE no ejecuta estos customizers JWT.

El [ADR 0003](adr/0003-perfil-oidc-politicas-y-limites.md) fija el perfil `construk-code-v1`, el catálogo de capacidades, la latencia de revocación y las políticas de acciones privilegiadas. La API administrativa y UserInfo consultan estado online sin caché positiva. Para APIs externas privilegiadas se exige ese mismo perfil; su configuración en la biblioteca y el step-up por acción siguen en SDK-01/02/03 y MFA-03. No debe confundirse una decisión de arquitectura con una protección ya implementada.

La extensión `urn:construk:auth:authorization:v1` contiene roles restringidos a la aplicación de la audiencia seleccionada y los scopes concedidos. Es una instantánea de emisión para consumidores JWT. UserInfo/introspección conservan los aliases `roles` y `authorities` para los clientes existentes. `IdentityClaims` centraliza los datos profile/email; `email_verified` permanece false mientras no exista verificación real.

## Client ID Metadata Documents para clientes MCP

El servidor anuncia `client_id_metadata_document_supported` solo cuando `OIDC_CLIENT_ID_METADATA_DOCUMENT_URLS` contiene una lista de URLs HTTPS exactas, separadas por comas, con ruta y sin query ni fragmento. Cada URL debe corresponder además a un cliente ya registrado en la base de datos con el mismo `client_id`, cliente público, método de autenticación `none` y PKCE obligatorio. Se valida en autorización y al canjear el código; no se habilita Dynamic Client Registration.

El registro persistido del servidor es la política efectiva del cliente. No se descarga el documento remoto: el borrador OAuth permite asociar previamente una URL de cliente a metadatos registrados por otros medios. El cliente debe publicar su documento en esa URL y hacer coincidir literalmente `client_id`; el servidor limita la aceptación a la allowlist y a la ficha preinscrita. El URL también debe caber en la columna actual de `client_id` (100 caracteres).

Para un cliente OpenClaw MCP, registra callback exacto `https://<gateway-publicOrigin>/oauth/mcp/callback`, grant `authorization_code` (y `refresh_token` si se concede `offline_access`), scopes `openid mcp.read` y, si se habilita la captura revisable, `mcp.capture`, además de la audiencia de recurso ConsGest. Asigna esa misma audiencia también al cliente confidencial que el resource server usa para introspección; Auth solo permite que ese cliente introspeccione tokens destinados a sus audiencias. Que un scope aparezca en Discovery no lo concede a ningún cliente: debe asignarse al cliente en su configuración y el resource server debe validar el scope y sus permisos de negocio. En OpenClaw usa `auth: "oauth"` y `oauth.identity: "per-requester"`; cada remitente autorizado inicia su propia sesión OAuth. No uses credenciales compartidas para solicitudes de Telegram de varias personas.

La capacidad queda apagada por defecto en despliegues que no configuran una URL MCP. En los entornos habilitados hay que publicar el documento del cliente, registrar la ficha y audiencia, asignar también la audiencia al cliente de introspección del recurso y verificar el flujo con OpenClaw.

**Estado de producción (30/10/2026):** Auth y ConsGest están saludables. Discovery y la ficha CIMD de OpenClaw responden HTTP 200; los metadatos OAuth del recurso ConsGest responden HTTP 200 y `/mcp` presenta el desafío Bearer esperado. Cloudflare conserva excepciones Bypass independientes y exactas para el documento CIMD, callback, metadatos y endpoint MCP; las aplicaciones raíz siguen protegidas por Access. Auth está desplegado desde la rama `codex/mcp-oauth-cimd` en `6a1f44f`; su CSP permite el origen `https://openclaw.construk.es` para completar el callback.

La base `auth` contiene la ficha pública `https://openclaw.construk.es/oauth/mcp-client.json` con PKCE, callback exacto, scopes `openid mcp.read mcp.capture offline_access` y la audiencia `https://gestion.construk.es/mcp`. La introspección la hace un cliente confidencial dedicado, `consbonela-gestion-mcp-rs`, que solo tiene esa audiencia; `consbonela-gestion` (login web) conserva únicamente `CONSGEST`, porque un authorize sin `resource` de un cliente con varias audiencias se rechaza con `invalid_target`. Sin la audiencia en el cliente que introspecciona, Auth responde `active=false` aunque el token sea válido. El seed `db/seed-openclaw-mcp.sql` recibe el hash Argon2id del secreto por `-v rs_secret_hash` y nunca se guarda en Git.

Con el consentimiento ya guardado, OpenClaw informa de un principal conectado. La introspección devuelve `active=true`, y las llamadas MCP `initialize`, `tools/list` y `mis_tareas_pendientes` respondieron HTTP 200; el recurso anunció cuatro herramientas y la consulta personal devolvió cero tareas abiertas. La página del navegador mostró una vez el mensaje genérico de inicio incompleto; falta confirmar desde un nuevo mensaje en Telegram que el agente reintenta la herramienta con la sesión ya corregida, además de documentar renovación, logout y revocación.

## Subjects OIDC por sector

El tipo de `sub` se configura por **cliente** en `subjectType`: `public` es el valor predeterminado y conserva el mismo identificador entre clientes; `pairwise` asigna un identificador opaco diferente por sector. Las emisiones, refresh, access JWT, introspección, UserInfo y los mensajes de back-channel logout mantienen el mismo `sub` pairwise. Discovery anuncia `pairwise` solo cuando hay una clave de servidor utilizable; si falta, anuncia únicamente `public` y la API administrativa no permite crear o conservar clientes pairwise.

Para habilitarlo, configura `OIDC_PAIRWISE_SUBJECT_SECRET` en el entorno del servidor con al menos 32 bytes UTF-8 aleatorios, idénticos en todas las instancias. No lo guardes en Git ni lo cambies sin planificar su recuperación. El secreto deriva mappings nuevos mediante HMAC-SHA-256; el `sub` emitido se persiste en `oidc_pairwise_subject`, por lo que la rotación del secreto no altera identidades ya asignadas. Los mappings no tienen FK a usuario y se conservan como tombstones para no reasignar un `sub` tras borrar una cuenta. La tabla forma parte del respaldo cifrado y de su restauración.

El cliente pairwise necesita redirect URIs registrados. Si todos comparten host, se puede omitir `sectorIdentifierUri`; el host normalizado de esos URI es el sector. Si hay más de un host, se requiere `sectorIdentifierUri`: debe ser una URL HTTPS cuyo documento JSON sea un array que incluya literalmente cada redirect URI registrado. El servidor verifica la respuesta, tamaño, contenido, destinos DNS públicos y no sigue redirecciones. Cuando se proporciona, el host de esa URL define el sector. Estos requisitos siguen [OIDC Core, sección 8.1](https://openid.net/specs/openid-connect-core-1_0.html#PairwiseAlg).

La política de subject y el sector efectivo quedan bloqueados tras la primera emisión de identidad para el cliente; para cambiar de tipo o sector hay que registrar otro cliente. El documento sector puede actualizarse si sigue incluyendo todos los redirect URIs y mantiene el mismo host sector. Las APIs internas que reciben un `sub` OIDC lo resuelven mediante `client_id`; no deben tratar el valor como ID local. Los endpoints del OP que necesitan la identidad local fallan cerrados si no hay mapping válido.

En una instalación nueva, `db/schema.sql` ya contiene estas columnas y la tabla. En una base existente, aplica primero `db/2026-10-23_oidc_pairwise_subjects.sql`: crea el almacenamiento y marca como inmutables los clientes que ya tienen credenciales o bindings activos, sin modificar sus subjects públicos existentes. Haz y verifica una copia antes de cualquier migración.

### Perfil RFC 8707 de recurso único

El servidor admite el parámetro `resource` de RFC 8707 como **un URI absoluto RFC 3986**, sin fragmento y de hasta 255 caracteres. Un valor vacío no equivale a omitir el parámetro: produce `invalid_target`. Se compara literalmente con un valor `aud` registrado y asignado al cliente: este perfil no normaliza URI ni sigue alias. Por tanto, un URI configurado como audiencia se usa a la vez como indicador de recurso y como claim `aud`; los identificadores de audiencia abstractos existentes siguen válidos como audiencias por defecto, pero no se pueden seleccionar mediante `resource`.

Se emite un access token para un único recurso. El cliente selecciona el destino durante la autorización; al canjear el código puede omitir resource para conservarlo o repetirlo exactamente, pero no cambiarlo. En la petición de refresh también puede omitirse para conservar el recurso de la concesión o repetirse exactamente; cambiar de destino exige una autorización nueva. Para renovar, la audiencia de la concesión debe seguir asignada al cliente; si se retira, el refresh falla con invalid_target. El fallback heredado solo se conserva mientras la política de audiencias nunca se haya configurado explícitamente y el valor coincida exactamente con app.code (o con clientId si no tiene aplicación). Al guardar una asignación —incluso vacía— la política queda configurada; retirar después todas las audiencias no reactiva el fallback. Las bases existentes deben aplicar db/2026-11-12_oidc_client_audience_policy.sql, que conserva esta distinción para clientes con asignaciones actuales. client_credentials permite seleccionar un recurso asignado. Si hay varias audiencias asignadas, el cliente debe elegir una; no se adivina un destino. Los valores malformados, desconocidos, ambiguos o incompatibles con la concesión producen invalid_target; parámetros resource repetidos producen invalid_request.

Este perfil no acepta varios parámetros `resource` ni emite access tokens con varias audiencias. RFC 8707 permite a los servidores rechazar destinos no admitidos; mantener una sola audiencia reduce la confianza cruzada que implica un token bearer compartido. El perfil se limita deliberadamente a valores URI registrados literalmente; una futura necesidad de mapear URI públicos a identificadores `aud` abstractos requiere una configuración explícita de ese mapeo.

## Algoritmos de ID token y claims solicitados

Cada cliente puede configurar `id_token_signed_response_alg` mediante la API administrativa. El valor predeterminado es `RS256`, que debe seguir disponible como algoritmo base de OpenID Connect. Se admiten `RS256`, `RS384`, `RS512`, `ES256`, `ES384` y `ES512`; las claves RSA deben tener al menos 2048 bits y las curvas EC deben corresponder al algoritmo. Una clave solo se anuncia como utilizable si está activa, publicada, es única para ese algoritmo y se puede descifrar. Discovery publica `id_token_signing_alg_values_supported` de forma dinámica. Si la clave del algoritmo configurado no está disponible, la emisión falla con `temporarily_unavailable`; nunca cambia silenciosamente de algoritmo. La clave RS256 sigue siendo necesaria incluso cuando un cliente usa otro algoritmo.

Datos de perfil opcionales: con el scope `profile`, `/userinfo` y la introspección añaden `name` (nombre del perfil, o el usuario si está vacío), `locale` y `zoneinfo` si la persona los ha rellenado en su perfil; con el scope `phone`, `phone_number`. Los vacíos no se emiten, y la pantalla de consentimiento los lista. La foto y el cargo no salen como claims.

La API de administración admite `allowedClaims` por cliente, limitado al catálogo `email`, `email_verified`, `name` y `preferred_username`. Esta allowlist solo controla las solicitudes individuales del parámetro `claims`; no restringe los claims que ya conceden los scopes `profile` y `email`. Para pedir individualmente uno de esos claims no hace falta solicitar el scope amplio correspondiente, pero la petición sigue necesitando `openid` y scopes válidos autorizados para el cliente.

El endpoint de autorización admite el parámetro estándar `claims` con los destinos `id_token` y `userinfo`. Se aceptan los calificadores `essential`, `value` y `values`; las comparaciones de valor son exactas. Por ejemplo:

```json
{"id_token":{"email":{"essential":true}},"userinfo":{"name":null}}
```

`userinfo` añade los claims individuales a los que ya resultan de los scopes, mientras que `id_token` añade únicamente los claims pedidos a los claims base del ID token. Una claim opcional ausente o cuyo valor no coincide se omite; `essential` expresa la importancia para el cliente y no convierte por sí solo su ausencia en error. La excepción protocolaria de `sub` se aplica: se conserva el subject calculado por el servidor y un `value`/`values` que no coincida hace fallar la autenticación. Los claims se vinculan a su destino y el consentimiento persistido cubre nombre, destino y carácter esencial; los calificadores de valor siguen siendo específicos de cada petición. La petición no puede sobrescribir `iss`, `sub`, `aud`, tiempos, scopes ni evidencia de autenticación. Discovery anuncia `claims_parameter_supported=true` y el catálogo publicado en `claims_supported`. Este perfil acotado no implementa todas las claims estándar ni Request Objects JAR. Véanse [OIDC Core, solicitud de claims individuales](https://openid.net/specs/openid-connect-core-1_0.html#IndividualClaimsRequests) y [ID Token](https://openid.net/specs/openid-connect-core-1_0.html#IDToken).

Para una base existente se puede aplicar `db/2026-10-23_ext06_algorithm_claims.sql`; las instalaciones nuevas usan `db/schema.sql`.

## Autenticación, consentimiento y sesión

- Autorización admite GET y POST. Se validan cliente, redirect y parámetros antes de guardar una continuación de login. Un POST externo no exige CSRF; login, consentimiento, MFA, cambios de cuenta y confirmación de logout sí conservan CSRF.
- `prompt` admite none, login, consent, select_account y combinaciones válidas. none no puede combinarse. login/select_account conducen a una nueva autenticación donde se puede elegir otra cuenta; la continuación no repite indefinidamente esa petición.
- `max_age` usa evidencia del login, independiente de la antigüedad de la contraseña. Los ID tokens incluyen auth_time y los métodos amr realmente completados. Refresh conserva la evidencia original. Las autorizaciones históricas sin evidencia no reciben un timestamp inventado.
- El consentimiento persistido se reutiliza para scopes ya concedidos. `prompt=consent` exige una decisión nueva. offline_access requiere consentimiento que lo incluya y el grant refresh habilitado. Reducir scope en refresh limita ese access token y no borra los scopes de la concesión original.
- Cada autorización tiene un transaction_id desde el login inicial, caduca a los diez minutos y mantiene separados consentimiento y retos MFA. Hay un máximo de diez flujos pendientes por sesión. Login, contraseña, MFA y consentimiento requieren ese ID explícito; no se elige el cliente desde el formulario ni se usa un alias de último flujo. Una nueva autenticación limpia los gates previos. Las operaciones de una sesión se coordinan para impedir que la misma continuación emita dos códigos en paralelo. Cancelar MFA/consentimiento termina solo esa transacción y devuelve access_denied con el state original.
- Cada concesión tiene una familia de refresh. Reutilizar/revocar su refresh revoca esa familia. No hay recuperación de tokens en texto plano ni ampliación automática de la revocación a otras familias por compatibilidad antigua.
- La familia tiene ahora una fila propia en `oidc_token_family`, independiente de la credencial inicial. La concesión conserva los scopes y la evidencia originales. Mantener los digests de refresh rotados hasta su vencimiento sigue siendo necesario para detectar reutilización; `RetentionService` los elimina después de la expiración más el periodo de gracia (`retention.grace`, siete días por defecto). Ver [retención y limpieza](OPERATIONS.md#retención-y-limpieza-ops-04).
- Antes de canjear un código o rotar un refresh, el servidor coteja los scopes de la concesión con la política actual del cliente. Un scope retirado ya no aparece en tokens nuevos; el refresh puede pedir un subconjunto que siga permitido. Retirar `openid` u `offline_access` invalida el refresh de la concesión OIDC con `invalid_scope`, aunque se pida un subconjunto.
- La sesión OP se persiste y se vincula al cliente y a los códigos emitidos por el navegador. Su límite absoluto se configura con `OIDC_OP_SESSION_MAX_LIFETIME_SECONDS` (`oidc.op-session-max-lifetime-seconds`), por defecto 2.592.000 segundos (30 días); se rechazan valores fuera de 60–2.592.000. La caducidad también respeta `server.servlet.session.timeout`. Cerrar/caducar la sesión del navegador no elimina automáticamente concesiones offline válidas. El cierre explícito por dispositivo y el global se distinguen de ese logout normal.
- SES-03 implementa el núcleo de cierre explícito por OP y global. El primero alcanza sus bindings, códigos y concesiones asociadas; el global y los cambios de credenciales invalidan también la época de la evidencia anterior, incluso antes de crear una OP. La API y el portal de esas acciones siguen en SES-04. Retirar consentimiento invalida su recibo persistido: reanudar un flujo previamente aprobado no lo restaura. Ver [ADR 0004](adr/0004-barreras-revocacion-y-aislamiento.md).
- Logout permite omitir client_id y redirect. Valida firma, issuer, audiencia y asociación de sesión del id_token_hint. Un hint recientemente expirado se admite durante un día si corresponde a la sesión actual; sin sesión debe seguir vigente. La acción se confirma con CSRF; sin redirect termina con 204.

`request` y `request_uri` devuelven sus errores explícitos de capacidad no soportada. Discovery anuncia false para Request Objects y Request URI; `claims_parameter_supported` refleja que el parámetro `claims` sí está disponible con el perfil acotado descrito arriba. No se realizan peticiones de red a un `request_uri`. UserInfo admite GET/POST. Los errores de parámetros requeridos, duplicados o de tipo se responden como errores OAuth: en `/authorize`, por callback solo con cliente y redirect inequívocamente validados; en endpoints de token, como JSON. Los parámetros exactamente vacíos del endpoint de token se tratan como omitidos, excepto `resource`, cuyo valor vacío produce `invalid_target`; los parámetros obligatorios producen `invalid_request` y `scope=""` en refresh reutiliza los scopes de la concesión. No se recortan credenciales ni se altera state. Los scopes se separan exclusivamente con espacios ASCII; tabuladores, saltos de línea y otras sintaxis se rechazan.

## Instalación y arquitectura

Desde OID-03, reutilizar un código consumido con cliente, redirect y PKCE válidos revoca su concesión y familia, incluidos los tokens renovados, y devuelve `invalid_grant`. La revocación queda confirmada pese al error de protocolo. Los intentos con cliente, secreto, redirect o PKCE incorrectos no revocan autorizaciones legítimas. El código conserva el vínculo de familia tras su expiración para detectar reutilización; `RetentionService` solo purga la familia y sus credenciales asociadas tras vencer la expiración absoluta más `retention.grace` (siete días por defecto). Ver [retención y limpieza](OPERATIONS.md#retención-y-limpieza-ops-04) y el [ADR 0009](adr/0009-reuso-codigo-y-suite-oficial-local.md), que detalla transacción, bloqueo y límites de JWT local.

El proyecto no tiene datos de producción que conservar. Para una instalación nueva, cargar `db/schema.sql` en una base vacía y realizar el bootstrap administrativo de confianza. En las actualizaciones, `deploy/vps/desplegar-auth.sh` aplica una vez cada migración `db/20*.sql` y después reconcilia `schema.sql`; en otros entornos debe conservarse ese orden. Las credenciales se almacenan mediante digest y las claves privadas mediante AES-256-GCM; la lectura de formatos antiguos en texto plano se rechaza. Los SQL históricos que no coinciden con `20*.sql` no forman parte de ese proceso. Hibernate valida el esquema y no lo modifica.

Las operaciones de seguridad requieren READ_COMMITTED, configurado con `spring.datasource.hikari.transaction-isolation=TRANSACTION_READ_COMMITTED`. El bloqueo compartido comprueba el aislamiento real y rechaza transacciones externas incompatibles sin confirmar cambios parciales. La indisponibilidad temporal se devuelve como `temporarily_unavailable` (HTTP 503 fuera del callback de autorización). No se cambian opciones globales de la base de datos para ocultar conflictos de snapshots.

Se conserva el motor actual y se separan política de token, evidencia, claims y continuaciones. Se evaluaron los puntos de extensión de [Spring Security Authorization Server 7.0](https://docs.spring.io/spring-security/reference/7.0/servlet/oauth2/authorization-server/configuration-model.html). Una sustitución completa necesita adaptar las autorizaciones persistidas y gates MFA/consentimiento, además de conservar bloqueo, digests y rotación; esa sustitución no forma parte de esta actualización. Las interfaces separadas permiten abordarla posteriormente con las regresiones presentes.

Las páginas login/password/MFA/consentimiento usan rutas relativas. Su marca se configura con `assets/branding.json` (nombre y logo local). `portal-admin` publica únicamente configuración de marca; el issuer, secreto y origen del cliente `portal-admin-bff` se configuran en el servidor. En el modo predeterminado, JDBC comparte las sesiones, los límites por IP/cliente y las transacciones BFF mediante PostgreSQL; el perfil local usa sesiones y estado en memoria por instancia. La implementación compartida no implica que la alta disponibilidad esté validada: siguen pendientes las pruebas de despliegue multiinstancia. Los subjects pairwise están implementados como política administrativa por cliente, condicionada a la clave de servidor descrita arriba. DPoP se describe más abajo; el registro dinámico no se implementa. `client_credentials` sí está disponible como grant OAuth 2.0 para clientes confidenciales y recursos autorizados: identifica al cliente de servicio, no a una persona, y no autentica al usuario en OpenID Connect. El grant no emite ID token ni refresh token; véase [Client Credentials](CLIENT_CREDENTIALS.md). La selección `resource` es de audiencia única y no equivale a soporte completo de RFC 8707.

OID-02 aporta el RP y la API independientes; OID-03 ejecuta localmente la suite oficial del perfil elegido con ambos formatos, conservando avisos y revisiones. Estas pruebas no equivalen a certificación OpenID. El despliegue público/proxy, HA y la revalidación final tras BFF/SDK mantienen sus tareas. El [análisis actualizado](history/OIDC_ANALISIS_2026-10-16.md) y el [plan de acción](PLAN_ACCION_IDENTIDAD_2026-10-15.md) enlazan los resultados actuales; `docs/audit/oidc-hardening-results.json` conserva la auditoría histórica del 8 de octubre.


## Perfil de autorización y hints

Se admite `response_type=code` con modo `query`, declarado en Discovery. Los modos `fragment`, `form_post`, desconocidos o ambiguos devuelven HTTP 400 sin código, callback ni parámetros OAuth de error. No se interpreta un modo desconocido como query.

`id_token_hint` en autorización verifica firma asimétrica, clave publicada, issuer, audiencia del cliente y claims de identidad. Un hint expirado puede identificar una autenticación anterior: no sirve como bearer ni evita contraseña, MFA o consentimiento. Con `prompt=none`, una sesión de otro usuario produce `login_required`; en modo interactivo fuerza login y una identidad incorrecta tras ese login termina con error, sin bucle. El hint y modo se preservan en las continuaciones.

## Portal y configuración del despliegue

`portal-admin` es una SPA en el mismo origen que el BFF de auth-server. El navegador solo inicia
sesión por `/auth-server/bff/portal-admin/login`, consulta `/session` y usa el proxy de API del
BFF; no es un cliente OIDC y no recibe access, refresh ni ID tokens. El RP `portal-admin-bff` es
confidencial, usa Authorization Code + PKCE S256 y `client_secret_basic`, y valida state, nonce,
issuer, firma, audiencia y claims del ID token en el servidor. Su sesión usa cookies `Secure`,
`HttpOnly` y `SameSite`; las escrituras validan CSRF y origen. El logout revoca el refresh, cierra
la sesión del BFF y, cuando el OP publica `end_session_endpoint`, completa también el cierre del
OP. Los detalles de rutas, cookies y límites están en el [ADR 0018](adr/0018-bff-portal-sesion-rp.md).

La configuración pública `portal-config.js` no contiene issuer, credenciales, rutas de API ni
tokens; permite personalizar la marca:

```javascript
window.portalAdminConfig = {
  brandName: 'Mi organización',
};
```

El secreto se inyecta en el servidor mediante `BFF_PORTAL_ADMIN_CLIENT_SECRET` o su fichero
montado; `BFF_PORTAL_ADMIN_ORIGIN` y `bff.portal-admin.issuer` definen el origen y el issuer, que
deben coincidir con las URIs exactas registradas para el cliente. En desarrollo el portal usa el
proxy local al mismo origen; en staging/producción, portal, BFF y API comparten origen. No cambiar
callback, logout ni destinos en JavaScript.

Para sustituir la marca del servidor sin recompilar, poner `assets/branding.json` y el logo, por ejemplo `assets/logo.svg`, en un directorio externo y configurar `SPRING_WEB_RESOURCES_STATIC_LOCATIONS=file:/app/auth-ui/,classpath:/static/`. Ejemplo JSON: `{"name":"Mi organización","logo":"assets/logo.svg"}`. Los recursos personalizados se priorizan; el logo queda restringido al mismo contexto y origen. Mantener las políticas de cookies, CSRF y CSP.

## Pushed Authorization Requests (PAR)

El servidor publica `pushed_authorization_request_endpoint` en discovery y acepta solicitudes `application/x-www-form-urlencoded` autenticadas con el método registrado del cliente. Emite referencias aleatorias `urn:ietf:params:oauth:request_uri:` ligadas al cliente; tienen un solo uso, caducan y nunca provocan una descarga de URI remota. En `/authorize`, los únicos parámetros permitidos junto a `request_uri` son `client_id`; los datos de autorización deben venir del push para impedir overrides.

PAR es opcional por defecto y `require_pushed_authorization_requests` se anuncia como `false`. Para exigirlo globalmente, establece `AUTH_PAR_REQUIRED=true`. Ajustes adicionales:

| Variable | Valor por defecto | Rango | Efecto |
| --- | --- | --- | --- |
| `AUTH_PAR_REQUEST_URI_LIFETIME_SECONDS` | `90` | `5`–`600` | Vida de la referencia PAR. |
| `AUTH_PAR_MAX_REQUEST_BYTES` | `16384` | `1024`–`16384` | Tamaño máximo aceptado para el formulario PAR. |

### PAR obligatorio por cliente (ASVS 10.4.13)

Sin encender `AUTH_PAR_REQUIRED` para todos, se puede exigir PAR a un cliente concreto:

- **Apagado por defecto.** Se activa en el portal (ficha del cliente › Seguridad › «Exigir PAR») o con `PUT /admin/clients/{clientId}/par` y `{"requirePushedAuthorizationRequests": true}` (`GET` para consultarlo). Pide la confirmación reforzada (step-up) y queda en la auditoría como `CLIENT_PAR_SET`.
- **Con el ajuste encendido**, una petición a `/authorize` de ese cliente sin `request_uri` recibe el mismo error que con el ajuste global; los demás clientes no cambian.
- **Antes de encenderlo**, la aplicación debe enviar la petición por `/par` (el SDK y Spring Security 7 lo admiten). Si no, sus inicios de sesión dejarán de funcionar.
- Viaja en la exportación de configuración (`requirePushedAuthorizationRequests`, acción `CLIENTE_PAR`).
- Migración aditiva `2026-11-29_par_por_cliente.sql` (`oidc_client.require_pushed_authorization_requests`, `false` por defecto); la versión anterior del servidor la ignora.

Pruebas: `AsvsL3HardeningTest`, `AdminApiIntegrationTest`, `ConfigTransferApiTest` y `client-par-panel.component.spec.ts`.

La metadata OIDC `request_uri_parameter_supported` continúa en `false`: no se aceptan Request URIs arbitrarios de JAR. Una referencia emitida por el endpoint PAR sí es válida para el endpoint de autorización conforme a [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126.html).

## Cabeceras de aislamiento e informes de CSP

Todas las respuestas del servidor y del portal llevan:

- `Cross-Origin-Opener-Policy: same-origin` (ASVS 3.4.8): otra pestaña no puede manejar la ventana de login. Si un cliente abre el login en una ventana emergente y espera recibir el resultado con `window.opener`, poner `AUTH_CROSS_ORIGIN_OPENER_POLICY=same-origin-allow-popups` (o `unsafe-none` como último recurso). Gestión y el marketplace usan redirecciones y no lo necesitan.
- `Cross-Origin-Resource-Policy: same-site` (ASVS 3.5.8): otro sitio no puede incrustar recursos autenticados; los subdominios de construk.es sí.
- La CSP termina en `report-uri /csp-report` (ASVS 3.4.7). El navegador envía allí cada bloqueo; el servidor solo guarda la directiva y el origen bloqueado (sin ruta ni consulta), los cuenta en la métrica `auth.csp.violations{directive}` y escribe como mucho 30 líneas por minuto. Una directiva desconocida se cuenta como `other` y la ruta comparte el límite por IP de 60 peticiones por ventana. Siempre responde `204` (salvo `429`). Con un `context-path`, el informe va a `<context-path>/csp-report`.

## Despliegue con varias instancias

Las familias de refresh y el bloqueo de claves se coordinan mediante PostgreSQL. En el modo predeterminado, Spring Session, los límites por IP/cliente y las transacciones BFF también usan almacenamiento JDBC compartido; el perfil local mantiene sesiones y estado en memoria por instancia. La infraestructura multiinstancia no se ha desplegado ni validado en esta actualización: antes de operarla, probar pérdida de nodo y rotación simultánea entre nodos. Configurar cabeceras reenviadas solo desde proxies confiables y definir `AUTH_TRUSTED_PROXIES` con las direcciones de los proxies propios.

## Cliente propio (sin pantalla de consentimiento)

Un cliente marcado como **propio** (*first-party*) inicia sesión sin mostrar la pantalla de consentimiento. Está pensado para las aplicaciones de la propia organización; nunca para aplicaciones de terceros.

- **Apagado por defecto.** Lo activa solo el superadministrador global, con la confirmación reforzada habitual: en el portal, ficha del cliente, pestaña de seguridad, «Cliente propio»; o `PUT /admin/superadmin/clients/{clientId}/first-party` con `{"firstParty": true}` (`GET` para consultarlo). Cada cambio queda en la auditoría como `CLIENT_FIRST_PARTY_SET`.
- **Solo clientes confidenciales.** Marcar uno público devuelve 422; si un cliente marcado pasa a público, la marca deja de tener efecto.
- **El consentimiento se registra igualmente**, con los scopes pedidos, cuando el inicio de sesión ya está completo (después del segundo factor si lo hay). La persona lo ve y lo puede retirar en su perfil como cualquier otro; si lo retira, se vuelve a registrar en el siguiente inicio de sesión.
- `prompt=consent` sigue mostrando la pantalla. `prompt=none` deja de devolver `consent_required` para ese cliente.
- La marca **no viaja** en la exportación de configuración: se activa en cada instalación. Los scopes que puede pedir el cliente siguen limitados a los que tiene asignados.
- Migración aditiva `2026-11-17_client_first_party.sql` (columna `oidc_client.first_party`, `false` por defecto); la versión anterior del servidor la ignora.

Pruebas: `FirstPartyConsentTest`, `AdminApiIntegrationTest` (permisos, cliente público, auditoría) y `client-first-party-panel.component.spec.ts`.

## Tokens ligados a la clave del cliente (DPoP, RFC 9449)

Con DPoP el cliente firma cada petición con una clave suya y el access token solo sirve junto a esa firma: un token robado no se puede usar sin la clave. Cubre ASVS V10.4.14 (L3).

- **Apagado por defecto y por cliente.** Se activa en el portal (ficha del cliente › Seguridad › «Exigir DPoP») o con `PUT /admin/clients/{clientId}/dpop` y `{"dpopBoundAccessTokens": true}` (`GET` para consultarlo). Pueden cambiarlo quienes administran el cliente, con la confirmación reforzada; auditoría `CLIENT_DPOP_SET`. Viaja en exportar/importar como `dpopBoundAccessTokens` (acción `CLIENTE_DPOP`).
- **Con el ajuste encendido**, `/token` exige exactamente una cabecera `DPoP` válida en el canje del código, la renovación, `client_credentials`, el intercambio de tokens y el sondeo del device grant (sin prueba, la autorización del dispositivo se conserva para reintentar). Sin ella o con una prueba mala responde `400 invalid_dpop_proof`. El token emitido lleva `cnf.jkt` (huella de la clave, RFC 7638) y la respuesta `token_type: "DPoP"`.
- **Con el ajuste apagado** se ignora la cabecera `DPoP` y todo sigue como antes (tokens al portador). Excepción: un token de sujeto ligado solo se puede intercambiar con una prueba de la misma clave.
- **Comprobaciones de la prueba:** firma con la clave pública de su cabecera (`ES256/384/512`, `PS256/384/512`, `RS256/384/512`; anunciados en `dpop_signing_alg_values_supported`), `typ` `dpop+jwt`, `htm` y `htu` de la petición (para `/token`, el `issuer` + `/token`), `iat` reciente y `jti` de un solo uso. En `/token` el `jti` se guarda 60 s en la base de datos (`oidc_dpop_proof_replay`), compartido entre instancias; en `/userinfo` se usa la comprobación de Spring Security, por instancia. No se piden nonces del servidor.
- **Renovación:** en clientes públicos el refresh token queda ligado a la misma clave (RFC 9449 §5); en los confidenciales lo protege la autenticación del cliente y cada renovación puede usar una clave nueva.
- **Uso del token:** `/userinfo` acepta `Authorization: DPoP <token>` con su prueba (y `ath`). La API de máquina (`/provision/**`, P2.24) y la API de cuenta (`/account/v1/**`, P2.27) también lo admiten, con una prueba por petición. Un token ligado presentado como `Bearer` se rechaza (RFC 9449 §7.2). La introspección devuelve `cnf.jkt` para que el servidor de recursos compruebe la prueba. El SDK `auth-rs-lib` (Java 25) lo hace solo; el SDK Java 8 rechaza los tokens ligados (no comprueba pruebas).
- **Antes de encenderlo**, la aplicación y todas las APIs a las que llama deben admitir DPoP; si no, dejarán de obtener o de usar tokens. Los tokens ya emitidos siguen valiendo hasta que caducan.
- Migración aditiva `2026-11-28_dpop_y_correo_segundo_factor.sql` (`oidc_client.dpop_bound_access_tokens`, `oidc_token.dpop_jkt`, `oidc_service_access_token.dpop_jkt` y la tabla `oidc_dpop_proof_replay`, purgada por la retención). La versión anterior del servidor ignora las columnas nuevas.

Pruebas: `DpopFlowTest`, `AdminApiIntegrationTest`, `DpopCheckTest` (SDK) y `client-dpop-panel.component.spec.ts`.
