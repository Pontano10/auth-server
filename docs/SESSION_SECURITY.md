# Seguridad de sesión por niveles

Cons pidió (27-10-2026) ajustar la sesión en tres niveles y ver qué nivel de seguridad resulta. Este documento describe cómo funciona y qué falta.

## Qué se configura

Desde el 27-11-2026 (petición de Cons) la sesión es **un ajuste con tres capas y cinco valores**, por nivel:

| Capa | Valores | Qué decide |
| --- | --- | --- |
| Inicio único (sesión del OP) | Duración máxima e inactividad | Cuánto vale haber entrado una vez para no volver a escribir la contraseña en ninguna aplicación. |
| Sesión de la aplicación (token de refresco) | Duración máxima e inactividad; «igual que el inicio único» por defecto | Cuánto sigue dentro la aplicación sin pedir nada. |
| Token de acceso | Duración | Lo que tarda en notarse un bloqueo o una baja. El token de identidad dura lo mismo (no se muestra aparte). |

Un **perfil** rellena los cinco valores de una vez; «Ajustar cada valor» permite cambiar cualquiera y el perfil pasa a «Personalizado»:

| Perfil | Inicio único | Sesión de la aplicación | Acceso | Nivel |
| --- | --- | --- | --- | --- |
| Alta seguridad | 12 h / 15 min | igual | 5 min | L3 |
| **Equilibrado** (global por defecto) | 24 h / 30 min | igual | 5 min | L2 |
| Recordarme | 30 días / 7 días | igual | 5 min | L1 |
| App móvil | 12 h / 15 min | 90 días / 30 días | 5 min | L1 |

Reglas: token de acceso ≤ inactividad de la sesión de la aplicación ≤ su duración máxima (como Okta); la sesión de la aplicación va de 1 min a 90 días y el acceso de 1 min a 1 día (con JWT, el servidor lo limita a `OIDC_JWT_ACCESS_TOKEN_MAX_LIFETIME_SECONDS`, 5 min por defecto). Si la sesión de la aplicación dura más que el inicio único, el panel lo avisa sin impedirlo. La inactividad de la aplicación se comprueba al renovar: si el último token de refresco se emitió hace más de ese tiempo, la renovación se rechaza (`invalid_grant`). La duración máxima cuenta desde que la aplicación obtiene la sesión y la rotación no la alarga. Un cliente de máquina (solo `client_credentials`) solo muestra el token de acceso.

Se guardan en la tabla `oidc_session_security` (una fila por nivel; `scope_id` es `global`, `app:<código>` o `client:<client_id>`; columnas `session_*`, `app_max_seconds`, `app_idle_seconds` con 0 = igual que el inicio único, y `access_seconds`). Un valor vacío en aplicación o cliente significa «heredar». Migración `2026-12-02_perfiles_de_sesion.sql`.

### Clientes que ya existían

Los clientes creados antes de los perfiles (y los que se crean o actualizan con los campos antiguos `accessTokenTtl`, `idTokenTtl` o `refreshTokenTtl`, por ejemplo desde el SDK o una importación anterior sin `tokenLifetimesInherited`) conservan sus duraciones como **«Personalizado»**, con el refresco sin inactividad, como hasta ahora (`oidc_client.token_lifetimes_inherited = false`). Gestión sigue igual. Al guardar la sesión de ese cliente desde el panel pasa a usar los perfiles; el panel parte de sus valores, así que guardar sin tocarlos no cambia nada. Un cliente nuevo creado desde el portal (ya no pide duraciones) hereda el perfil de su aplicación o el global. Las columnas `*_token_ttl` del cliente se siguen escribiendo con lo que se emite, para que `volver` siga funcionando.

## BFF del portal y transferencia

Estado al 28-11-2026: los perfiles están integrados en #224; los cambios del BFF y la transferencia descritos aquí están integrados en `main` `a4f9605` ([PR #227](https://github.com/construk/auth-server/pull/227)). Este chat no los ha desplegado.

El BFF toma la duración máxima y la inactividad de la **sesión de la aplicación** del cliente `portal-admin-bff`, resueltas con la misma precedencia. El OP envía al canjear el código y al renovar dos campos opcionales de `/token`: `refresh_expires_in` (segundos que quedan hasta la caducidad original del refresco) y `refresh_idle_timeout` (inactividad configurada). Son extensiones privadas y aditivas, admitidas por [RFC 6749 §5.1](https://www.rfc-editor.org/rfc/rfc6749#section-5.1), no campos estándar. Solo se emiten si el cliente usa perfiles y recibe refresco. No se añaden a la respuesta de credenciales de máquina.

El BFF recibe estos límites por HTTP, sin consultar repositorios ni servicios del OP (ADR 0018). Se fijan al entrar: la actividad y la rotación de tokens o del identificador no alargan la caducidad absoluta; cambiar el perfil se refleja en el próximo login. El OP sigue comprobando la validez del refresco en cada renovación y un `invalid_grant` cierra la sesión. Los dos campos deben llegar juntos, ser enteros positivos de hasta 90 días y acompañar a un refresco; una respuesta mal formada no crea sesión.

**Tope de entorno** (decisión de Cons del 28-11-2026, DA-33): el portal aplica siempre **el menor** entre el perfil de su cliente y `BFF_PORTAL_ADMIN_ABSOLUTE_TIMEOUT_SECONDS` / `BFF_PORTAL_ADMIN_IDLE_TIMEOUT_SECONDS`. Un perfil más largo que el tope no lo supera; uno más corto manda. La duración máxima se fija al entrar; el tope de inactividad se aplica también a las sesiones ya abiertas y si el tope se baja después. `GET /bff/portal-admin/session` devuelve `limits` (`idleSeconds`, `idleSource`, `absoluteSeconds`, `absoluteSource` con valor `client_profile` o `environment`, y los dos topes), y «Mi perfil → Sesiones» lo muestra como «Tu sesión en este portal»: qué tiempo se aplica, cuál de los dos manda y cuándo termina la sesión. Para un portal con sesiones más largas hay que subir las dos cosas: el perfil y las variables de entorno.

Las sesiones anteriores y los clientes que conservan sus TTL siguen con `BFF_PORTAL_ADMIN_ABSOLUTE_TIMEOUT_SECONDS` (8 h) y `BFF_PORTAL_ADMIN_IDLE_TIMEOUT_SECONDS` (30 min). Para que el portal use el perfil, se guarda la sesión de su cliente desde el panel. La migración aditiva `2026-12-04_inactividad_bff_por_sesion.sql` añade `auth_bff_session.idle_expires_at`; la purga respeta cada límite y admite filas antiguas sin ese valor. Una vuelta atrás puede cerrar sesiones con perfiles por aplicar otra vez los tiempos antiguos; no concede acceso adicional al OP.

Los cinco valores propios de cada ámbito y el modo heredado o antiguo de cada cliente viajan en [exportar/importar configuración](TRANSFERENCIA_CONFIGURACION.md#perfiles-de-sesión). No se exportan sesiones, identificadores ni tokens.

## Precedencia

Para cada valor por separado: **cliente, si no aplicación, si no global**. No es un tope: un cliente puede ser más laxo que su aplicación o que el global. Por eso la API y el portal avisan cuando un cliente queda en un nivel inferior al que daría el nivel superior.

Sin fila global, `SessionSecurityService` aplica el perfil **Equilibrado** (24 h, 30 min, sesión de la aplicación igual, acceso 5 min; decisión de Cons del 27-11-2026, antes 12 h y 15 min). Si el nivel global ya tenía valores guardados, se conservan. Son constantes del servicio, independientes de las variables de entorno descritas en «Límites del servidor».

## Nivel L0 a L3

Es una estimación **de los tiempos de sesión**, distinta del nivel interno de fiabilidad de un factor y de la evaluación ASVS completa. El panel ASVS general (P1.4-A) toma la más larga entre el inicio único con el techo del servidor y la sesión de la aplicación, igual que este nivel; elegir «Alta seguridad» no acredita por sí solo L3.

El nivel se calcula sobre los valores efectivos del cliente: el menor entre el del inicio único y el de la sesión de la aplicación (que admite hasta 90 días en L1). Los umbrales siguen los niveles de garantía de NIST SP 800-63B, en los que se apoya ASVS, y son **orientativos**: no hay certificación y conviene contrastarlos con ASVS cuando se verifique L2.

| Nivel | Duración máxima | Inactividad |
| --- | --- | --- |
| L3 | 12 h o menos | 15 min o menos |
| L2 | 24 h o menos | 30 min o menos |
| L1 | 30 días o menos | cualquiera |
| L0 | más de 30 días | cualquiera |

La respuesta incluye los cambios concretos para subir al siguiente nivel («reduce la duración máxima de 2 días a 24 h o menos»).

## API (solo superadmin; los PUT exigen step-up)

- `GET|PUT /admin/superadmin/session-security` (global; ambos valores obligatorios).
- `GET|PUT /admin/superadmin/session-security/apps/{código}`.
- `GET|PUT /admin/superadmin/session-security/clients/{clientId}`.

El cuerpo del PUT es `{maxSeconds, idleSeconds, appMaxSeconds, appIdleSeconds, accessSeconds}` (inicio único de 60 s a 30 días, la inactividad no puede superar la duración) o `{profile: "HIGH_SECURITY" | "BALANCED" | "REMEMBER_ME" | "MOBILE_APP"}`. Un campo ausente o `null` hereda; todos a `null` en aplicación o cliente borra el ajuste. Un cuerpo antiguo con solo `maxSeconds` e `idleSeconds` sigue valiendo y hereda el resto. La respuesta añade los valores propios y efectivos de cada capa con su origen, `profile` (el perfil que coincide con los valores en uso, o `CUSTOM`), `ownProfile`, `legacyTokenLifetimes` y `machine`.

La respuesta conserva `effectiveMaxSeconds` como el valor configurado tras resolver la herencia y añade `enforcedMaxSeconds`, el menor entre ese valor y el techo del servidor. El portal presenta ambos. La caducidad absoluta de una sesión ya creada se fija al autenticarse: un cambio del techo no la recalcula hasta que una autenticación nueva renueva esa sesión. Los valores configurados por cliente siguen evaluándose en cada `/authorize`.

## Portal

El panel «Sesión y nivel de seguridad» está en Seguridad global (pestaña «Sesión y nivel»), en la pestaña Seguridad de cada aplicación y en la de cada cliente. Muestra una frase con lo que se aplica, el selector de perfil y, en «Ajustar cada valor», las tres capas con el origen de cada valor. El formulario del cliente ya no pide duraciones de tokens.

## Cómo se aplica

En `/authorize`, antes de emitir nada, el servidor mira la sesión del navegador con los valores efectivos del cliente que pide el acceso:

- Si pasó más que la **duración máxima** desde el último login con contraseña, o más que la **inactividad** desde la última actividad de esa sesión, no se reutiliza: se pide un login nuevo (como con `max_age`). Con `prompt=none` el cliente recibe `login_required`.
- La inactividad se mide entre peticiones a `/authorize` (y demás actividad que renueva la sesión del OP); cada cliente se evalúa con su propio valor, así que una sesión puede valer para un cliente y no para otro más estricto.

## Cuentas de este navegador (selector de cuentas)

Como en Google, la página de inicio muestra **tarjetas** con las cuentas que ya entraron en ese navegador (5 por defecto; `auth.browser-accounts.max`, entre 1 y 10). Cada tarjeta lleva la foto de la persona o, si no tiene, sus iniciales; la foto se sirve desde `GET /login/accounts/photo` solo al navegador que recuerda esa cuenta:

- **Sesión iniciada:** un clic y se entra sin contraseña, siempre que la sesión del servidor siga viva y no supere la duración ni la inactividad del cliente que pide el acceso.
- **Pide la contraseña:** la sesión caducó; el clic abre el formulario con el usuario ya escrito.
- «Usar otra cuenta» abre el formulario vacío; «Quitar de este navegador» borra la tarjeta solo en ese navegador.

Funcionamiento: la cookie `__Host-auth-accounts` (HttpOnly, Secure, SameSite=Lax, 180 días) guarda un identificador aleatorio del navegador; en la base (`oidc_browser_account`, migración `2026-12-06_cuentas_del_navegador.sql`) solo se guarda su huella, el usuario y la sesión del servidor. Sobrevive a cerrar el navegador, a diferencia de las cookies de sesión. `prompt=login`, `max_age=0` y cerrar sesión siguen pidiendo la contraseña. Endpoints: `GET /login/accounts`, `POST /login/accounts/continue`, `POST /login/accounts/forget` (solo dentro de un inicio de sesión en curso). Borrar una cuenta (RGPD) borra sus tarjetas.

**Aviso antes de caducar (portal):** dos minutos antes de que la sesión del portal se cierre, aparece un aviso. Si es por inactividad, «Seguir conectado» la renueva con un clic; si es por la duración máxima, solo informa de la hora y ofrece volver a entrar. Cuenta la actividad de todas las pestañas del navegador y, al llegar la hora, pregunta al servidor antes de cerrar.

**Nombre de cada sesión:** en «Mis sesiones» (y en la ficha del usuario) cada sesión de navegador puede llevar un nombre libre de hasta 80 caracteres («Portátil de casa», «Móvil del trabajo») para reconocerla y cerrar las que no se reconozcan. `PUT /admin/user/{userId}/op-sessions/{sessionId}/description` (dueño o superadministrador, auditado como `DESCRIBE_OP_SESSION`); columna `description` en `oidc_op_session` (migración `2026-12-07_descripcion_de_sesiones.sql`).

La renovación de tokens de una aplicación (refresh) cuenta como actividad de la sesión del servidor, así que usar una aplicación ya no deja caducar por inactividad la sesión única.

## Límites del servidor

La precedencia cliente, aplicación y global resuelve los ajustes de sesión. La duración real también está limitada por la caducidad máxima de la sesión del servidor:

- Duración máxima: `OIDC_OP_SESSION_MAX_LIFETIME_SECONDS`, por defecto 30 días (el máximo que admite el panel). Solo sirve de red de seguridad: si alguien la baja, los ajustes mayores no tienen efecto y el panel lo avisa.
- Inactividad: tras iniciar sesión, `/authorize` deja la sesión del navegador viva hasta 30 días y aplica la inactividad configurada por cliente. `AUTH_SESSION_TIMEOUT` (15 min por defecto) solo limita los accesos sin terminar, antes de iniciar sesión.
- Los valores por defecto del nivel global son los del perfil Equilibrado mientras no se configure otra cosa.
- Cada cambio de ajustes queda en la auditoría (`UPDATE_SESSION_SECURITY`).

## Estado

- Implementados: ajustes globales, por aplicación y cliente; precedencia; cálculo del nivel; avisos; pantallas; aplicación de duración e inactividad en `/authorize`; límite de servidor como techo efectivo; auditoría de los cambios.
- Verificación: `PersistentSessionModelTest.authorizeResolvesClientThenApplicationThenGlobalSessionLifetime` y `authorizeResolvesInactivityPerClientThenApplicationThenGlobal` comprueban herencia y rechazo con sesión persistida. Los E2E `muestra la duración configurada y el máximo aplicable de sesión` y `hereda duración e inactividad desde aplicación y cliente` comprueban la presentación del techo efectivo y guardar/restaurar la herencia desde el portal. La PR #143, fusionada el 4-11-2026, pasó `verify`, `portal`, `browser`, `postgresql`, `image`, `e2e` y los demás gates requeridos.
