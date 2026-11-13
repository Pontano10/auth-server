# Seguridad de sesión por niveles

Cons pidió (27-10-2026) ajustar la sesión en tres niveles y ver qué nivel de seguridad resulta. Este documento describe cómo funciona y qué falta.

## Qué se configura

Dos valores, por nivel:

- **Duración máxima** de la sesión del OP (desde el último login con contraseña o MFA).
- **Inactividad permitida** antes de pedir un login nuevo.

Se guardan en la tabla `oidc_session_security` (una fila por nivel; `scope_id` es `global`, `app:<código>` o `client:<client_id>`). Un valor vacío en aplicación o cliente significa «heredar».

## Precedencia

Para cada valor por separado: **cliente, si no aplicación, si no global**. No es un tope: un cliente puede ser más laxo que su aplicación o que el global. Por eso la API y el portal avisan cuando un cliente queda en un nivel inferior al que daría el nivel superior.

Sin fila global, `SessionSecurityService` aplica sus valores iniciales: 12 h de duración máxima y 15 min de inactividad. Son constantes del servicio, independientes de las variables de entorno descritas en «Límites del servidor».

## Nivel L0 a L3

El nivel se calcula sobre los valores efectivos del cliente. Los umbrales siguen los niveles de garantía de NIST SP 800-63B, en los que se apoya ASVS, y son **orientativos**: no hay certificación y conviene contrastarlos con ASVS cuando se verifique L2.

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

El cuerpo del PUT es `{maxSeconds, idleSeconds}` (60 s a 30 días; la inactividad no puede superar la duración). Enviar los dos a `null` en aplicación o cliente borra el ajuste.

La respuesta conserva `effectiveMaxSeconds` como el valor configurado tras resolver la herencia y añade `enforcedMaxSeconds`, el menor entre ese valor y el techo del servidor. El portal presenta ambos. La caducidad absoluta de una sesión ya creada se fija al autenticarse: un cambio del techo no la recalcula hasta que una autenticación nueva renueva esa sesión. Los valores configurados por cliente siguen evaluándose en cada `/authorize`.

## Portal

El panel «Sesión y nivel de seguridad» está en Seguridad global (pestaña «Sesión y nivel»), en la pestaña Seguridad de cada aplicación y bajo el formulario de cada cliente.

## Cómo se aplica

En `/authorize`, antes de emitir nada, el servidor mira la sesión del navegador con los valores efectivos del cliente que pide el acceso:

- Si pasó más que la **duración máxima** desde el último login con contraseña, o más que la **inactividad** desde la última actividad de esa sesión, no se reutiliza: se pide un login nuevo (como con `max_age`). Con `prompt=none` el cliente recibe `login_required`.
- La inactividad se mide entre peticiones a `/authorize` (y demás actividad que renueva la sesión del OP); cada cliente se evalúa con su propio valor, así que una sesión puede valer para un cliente y no para otro más estricto.

## Límites del servidor

La precedencia cliente, aplicación y global resuelve los ajustes de sesión. La duración real también está limitada por la caducidad máxima de la sesión del servidor:

- Duración máxima: `OIDC_OP_SESSION_MAX_LIFETIME_SECONDS`, por defecto 30 días (el máximo que admite el panel). Solo sirve de red de seguridad: si alguien la baja, los ajustes mayores no tienen efecto y el panel lo avisa.
- Inactividad: tras iniciar sesión, `/authorize` deja la sesión del navegador viva hasta 30 días y aplica la inactividad configurada por cliente. `AUTH_SESSION_TIMEOUT` (15 min por defecto) solo limita los accesos sin terminar, antes de iniciar sesión.
- Los valores por defecto del nivel global siguen siendo 12 h de duración máxima y 15 min de inactividad mientras no se configure otra cosa.
- Cada cambio de ajustes queda en la auditoría (`UPDATE_SESSION_SECURITY`).

## Estado

- Implementados: ajustes globales, por aplicación y cliente; precedencia; cálculo del nivel; avisos; pantallas; aplicación de duración e inactividad en `/authorize`; límite de servidor como techo efectivo; auditoría de los cambios.
- Verificación: `PersistentSessionModelTest.authorizeResolvesClientThenApplicationThenGlobalSessionLifetime` y `authorizeResolvesInactivityPerClientThenApplicationThenGlobal` comprueban herencia y rechazo con sesión persistida. Los E2E `muestra la duración configurada y el máximo aplicable de sesión` y `hereda duración e inactividad desde aplicación y cliente` comprueban la presentación del techo efectivo y guardar/restaurar la herencia desde el portal. La PR #143, fusionada el 4-11-2026, pasó `verify`, `portal`, `browser`, `postgresql`, `image`, `e2e` y los demás gates requeridos.
