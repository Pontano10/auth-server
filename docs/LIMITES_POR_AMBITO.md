# Límites y restricciones por ámbito

Cada usuario tiene **una sola contraseña**. Las restricciones se reparten en tres clases y cada una vive en el ámbito donde tiene sentido. La precedencia es **cliente > aplicación > global**, y el global fija además unos **topes** que ningún ámbito inferior puede rebasar.

| Clase | Ejemplos | Ámbito |
| --- | --- | --- |
| Propiedades de la contraseña | longitud, complejidad, historial | **Solo global** (la contraseña es única). |
| Condiciones de acceso a una app | caducidad, MFA obligatorio | Cliente, aplicación y global. |
| Defensa frente a abuso | intentos fallidos, minutos de bloqueo | Cliente, aplicación y global, con topes globales. |

## Qué se puede ajustar y dónde

| Ajuste | Global | Aplicación | Cliente |
| --- | --- | --- | --- |
| Solicitudes de contraseña e intentos fallidos de MFA | Sí | Sí | Sí (vacío hereda) |
| Ventana del límite de contraseña y minutos de bloqueo de MFA | Sí | Sí | Sí (vacío hereda) |
| Caducidad de la contraseña (días, 0 = no caduca) | Sí | Sí | Sí (vacío hereda) |
| MFA obligatorio, métodos, nivel mínimo y factores | Sí (tope) | Sí | Sí (vacío hereda). Se editan en la vista MFA ([MFA.md](MFA.md)). |
| Email de contacto para bloqueos | Sí | Sí | No |
| Fortaleza de la contraseña (longitud, requisitos) | Sí | No | No |
| Historial de contraseñas | Sí | No (se ignora) | No |
| Duración e inactividad de la sesión | Sí | Sí | Sí (véase [Seguridad de sesión](SESSION_SECURITY.md)) |

La política de contraseña limita los intentos de login por nombre de usuario normalizado, cliente y dirección IP de origen. Cada intento se descuenta antes de comprobar la contraseña y un inicio de sesión correcto vacía ese contador, de modo que solo se acumulan los fallos: entrar varias veces seguidas desde el mismo sitio no se limita. Al superar el máximo desde un origen se responde 429 con `Retry-After`.

Además hay un tope por cuenta frente a intentos repartidos entre muchos orígenes: cuando una cuenta acumula el triple de los intentos permitidos dentro de la ventana, contando todos los orígenes, se rechazan los intentos que lleguen desde una red que nunca ha iniciado sesión con esa cuenta (pantalla de cuenta bloqueada). Las redes desde las que la persona ya entró siguen funcionando, así que un atacante no puede dejarla fuera. El tope se levanta solo al pasar la ventana. El múltiplo se ajusta con `IDENTITY_PASSWORD_ACCOUNT_WIDE_FACTOR` (por defecto 3; con 0 se desactiva el tope por cuenta). Ejemplo: con 5 intentos permitidos y factor 3, el tope salta a los 15 fallos; con factor 2, a los 10.

Una ventana de cero minutos desactiva ambos límites y siguen vigentes las cuotas generales de la ruta. Los bloqueos de contraseña ya activos conservan su fecha de expiración. Los fallos de MFA tras autenticación primaria mantienen sus contadores por aplicación y globales.

## Sin Cloudflare Access delante (Gestión AS-G1, 03-12-2026)

Auth Server no depende de una protección externa para frenar la fuerza bruta. Con o sin Cloudflare Access, estas capas actúan en el propio servidor y comparten su estado en la base (varias instancias):

| Capa | Ruta | Límite | Respuesta |
|---|---|---|---|
| Cuota por origen | `POST /login` y `POST /password/recovery/request` | 20 peticiones por minuto y dirección (IPv6 por su /64), sea cual sea la cuenta | 429 con `Retry-After` |
| Cuota por cuenta y origen | Las mismas | 10 por minuto para una misma cuenta desde un mismo origen | 429 con `Retry-After` |
| Intentos de la política | `POST /login` | Los fallos permitidos de la política de contraseña (cliente > aplicación > global, con topes) | 429 y bloqueo temporal |
| Tope por cuenta | `POST /login` | El triple de los intentos permitidos entre todos los orígenes; solo bloquea redes que nunca entraron con esa cuenta | Pantalla de cuenta bloqueada |
| Envíos de recuperación | `POST /password/recovery/request` | 5 solicitudes por hora y 60 s entre reenvíos por defecto ([PASSWORD_RECOVERY.md](PASSWORD_RECOVERY.md)) | Misma respuesta para cuentas que existen y que no |

- **Dirección de origen:** sale de la conexión. `X-Forwarded-For` o `CF-Connecting-IP` solo cuentan si vienen de un proxy de confianza (`AUTH_TRUSTED_PROXIES`, sin ninguno por defecto); de otro modo no se pueden usar para estrenar cuota.
- **Prueba:** `LoginWithoutEdgeProtectionTest` recorre la aplicación entera (no solo el filtro): 20 intentos por origen, 10 por cuenta, `Retry-After` y cabeceras falsificadas que no reinician la cuota. El detalle del filtro está en `AuthenticationRateLimitFilterTest`.
- **Cloudflare, opcional:** si el tráfico pasa por Cloudflare, una regla de límite de peticiones sobre `POST /auth-server/login` y `/auth-server/password/recovery/request` (por ejemplo, 30 por minuto y dirección, con bloqueo de 10 minutos) y Bot Fight Mode quitan carga antes de llegar al servidor. No sustituyen a las capas de arriba ni cambian sus valores.

## Cómo se ve en el portal

Cada pantalla de seguridad (global, aplicación y cliente) muestra arriba la cadena de niveles y, junto a cada valor, si está **definido aquí**, **heredado** de un nivel superior o **limitado por el tope global**. La página *Configuración › Cómo se aplica* (`/app/configuration`) calcula para una aplicación, cliente, grupo y persona concretos qué valor se aplica y qué nivel gana. Detalle en [PORTAL_REDISENO.md §8](PORTAL_REDISENO.md#8-vistas-separadas-y-herencia-visible-26112026).

## Topes globales (guardarraíles)

El nivel global define, en Seguridad › Acceso:

- Intentos fallidos: mínimo y máximo permitidos.
- Minutos de bloqueo: mínimo y máximo permitidos.
- Caducidad máxima en días (0 = sin tope). Con tope, una app o cliente no puede dejar la contraseña sin caducar ni superarlo.
- **Exigir MFA en todas las aplicaciones.** Si está activo, ninguna aplicación ni cliente puede dejar de exigirlo.

Los valores por defecto son permisivos (intentos 1–100, bloqueo 0–10080 min, sin tope de caducidad, MFA no forzado) para no cambiar el comportamiento existente; conviene ajustarlos.

**Aviso antes de caducar (ASVS 6.4.5):** si la contraseña caduca para ese cliente en los próximos 7 días, al iniciar sesión con ella se envía un único correo ES/EN por contraseña con la fecha y cómo cambiarla (Perfil › Contraseña). Solo a direcciones verificadas, sin enlaces ni credenciales. Días configurables con `IDENTITY_NOTIFICATIONS_PASSWORD_EXPIRY_REMINDER_DAYS` (0 lo apaga). Sin caducidad configurada, nada cambia.

**Cómo se aplican:** al guardar un valor de aplicación o de cliente fuera de los topes, la API responde 400. Si los topes se endurecen después, los valores ya guardados que los rebasen **se ajustan al tope al resolverlos**, sin tocar la base de datos.

## MFA obligatorio

Se exige MFA al iniciar sesión en un cliente cuando lo pide el usuario, la política de MFA del cliente/aplicación/global, un rol de la cuenta o el tope global. Qué métodos valen, el nivel mínimo y cuántos factores seguidos se piden se configuran en la vista MFA de cada ámbito: ver [MFA.md](MFA.md). Si la cuenta no tiene ningún método aceptado, el correo solo se usa cuando el ámbito lo acepta; si no, la página lo explica.

## API

- Global: `GET/PUT /admin/superadmin/security-policy` (campos `guard*` para los topes; nulo conserva el valor).
- Aplicación: `GET/PUT/DELETE /admin/superadmin/apps/{appCode}/security-policy` (`requireMfa` se acepta por compatibilidad y escribe en la política de MFA; nulo lo deja igual; `pwdHistorySize` se acepta pero se ignora).
- Cliente: `GET/PUT/DELETE /admin/superadmin/clients/{clientId}/security-policy`. Los campos nulos del `PUT` heredan.

Las escrituras exigen step-up de superadministrador. En el portal: Seguridad global (topes), Aplicaciones › Seguridad (aplicación) y la pestaña de seguridad de cada cliente.

## Migración

`apps/auth-server/db/2026-11-06_limites_por_ambito.sql` (idempotente; también en `schema.sql`) añade la tabla `oidc_client_security_policy` y las columnas de topes y `require_mfa`. Las filas existentes quedan sin cambios: ningún cliente sobrescribe nada.

Pruebas: `PolicyScopesTest`, `SecurityPolicyCoverageTest`, `AccessPolicyCoverageTest`.

## Contador global de fallos

El contador global agrega los fallos de MFA posteriores a la autenticación primaria. Cuando alcanza el máximo global se bloquea temporalmente el MFA de la cuenta. Los fallos de contraseña y de códigos de correo en flujos anónimos se registran para auditoría sin incrementar los contadores de bloqueo.

Migración: `apps/auth-server/db/2026-11-06_contador_global.sql` (idempotente; también en `schema.sql`) añade cuatro columnas a `oidc_user`. Prueba: `AccountSecurityCoverageTest`.

## Nivel de acceso L1–L3

El portal muestra, en Aplicaciones › Seguridad y en la pestaña de seguridad de cada cliente, el nivel que resulta de los valores **efectivos** (ya resueltos y acotados). No se declara a mano:

- **L1**: solo contraseña, o límites más laxos que los de L2.
- **L2**: MFA obligatorio, 10 intentos o menos (contraseña y MFA) y bloqueo de 5 minutos o más.
- **L3**: lo de L2 con 5 intentos o menos y bloqueo de 15 minutos o más.

Al pasar el ratón sobre el nivel se ve qué falta para el siguiente. Es una estimación, no una certificación (`access-level.ts`).

### Nivel ASVS por ámbito

Además del nivel de acceso, el panel «Nivel ASVS según los ajustes» está en tres sitios: Seguridad › ASVS (global), Aplicaciones › Seguridad y la pestaña de seguridad de cada cliente (solo superadministradores). Cada uno usa los valores efectivos de su ámbito y relaciona cada control de ASVS 5.0.0 con el ajuste que lo cumple ([asvs-ajustes.csv](security/asvs-ajustes.csv)):

- La fortaleza de la contraseña siempre es la global. Los intentos, el bloqueo de MFA y la caducidad se resuelven cliente > aplicación > global (y los topes globales).
- **MFA** (desde P1.4-A, DA-35): se lee la [vista de MFA](MFA.md) del ámbito. Cuenta como obligatorio si lo pide la política, sus topes, los límites, el cliente, un rol (solo con una persona en contexto) o si la política pide más de un factor o un nivel mínimo mayor que «Bajo», igual que al iniciar sesión. V6.3.3 de nivel 3 pide además que **todos** los métodos aceptados sean llave de seguridad o passkey: con TOTP aceptado se queda en L2.
- **Sesión:** cuenta la más larga entre el inicio único (con el techo del servidor) y la sesión de la aplicación, en duración e inactividad, porque mientras la aplicación renueve tokens la persona sigue dentro. En un cliente sin `refresh_token` solo cuenta el inicio único. Un cliente con duraciones antiguas renueva sin inactividad.
- En un cliente se añaden los controles de OAuth que aplican a sus concesiones: sin `implicit` ni `password` (V10.4.4), PKCE con `authorization_code` (V10.4.6), caducidad de la sesión de la aplicación (V10.4.8) y `private_key_jwt` (V10.4.16). Un cliente de máquina (solo `client_credentials`) solo se mide por estos controles: nadie inicia sesión con él.
- Autorización solo con PAR (V10.4.13, L3): solo en clientes con `authorization_code`; se cumple cuando el cliente exige PAR ([OIDC_CONFIGURATION.md](OIDC_CONFIGURATION.md#par-obligatorio-por-cliente-asvs-10413)).
- Tokens con prueba de posesión (V10.4.14, L3): solo se evalúa en clientes y se cumple cuando el cliente exige DPoP ([OIDC_CONFIGURATION.md](OIDC_CONFIGURATION.md#tokens-ligados-a-la-clave-del-cliente-dpop-rfc-9449)). Global y aplicación ya pueden llegar a L3.
- El correo no debe ser factor (V6.3.6, L3): falla si el código por correo está entre los [métodos de inicio](METODOS_DE_INICIO.md) del ámbito o, con MFA obligatorio, entre los métodos de MFA aceptados.
- Los paneles miden a una persona sin rol de administración: las exigencias por rol solo endurecen.
- El panel de una aplicación muestra sus valores; cada cliente puede rebajarlos y se mide en su pestaña.
- **Reglas de composición (V6.2.5, L1):** ASVS pide *no* obligar a usar mayúsculas, minúsculas, números o símbolos, porque llevan a patrones previsibles («Verano2026!»). Activar cualquiera de esos interruptores en Seguridad › Contraseñas deja el ámbito por debajo de L1, aunque parezca «más seguro». Lo que ASVS sí pide: longitud mínima ≥ 8 (recomendado 15 si no hay MFA obligatorio), admitir ≥ 64 caracteres y rechazar contraseñas filtradas (comprobación HIBP del servidor, `IDENTITY_PASSWORD_BREACH_CHECK=hibp` por defecto). El portal lo explica junto a los interruptores y en el panel («Por qué»).

El panel dice qué falta para el siguiente nivel y tiene un botón «Recalcular» tras cambiar ajustes. Es una estimación (`asvs-controls.ts`), no una certificación ni una declaración de conformidad.

## Sesión SSO reutilizada y MFA

Cada petición de autorización vuelve a evaluar si la aplicación exige MFA. Una sesión SSO iniciada sin segundo factor (o con otro método distinto del que pide esta aplicación) **no** vale para una aplicación que lo exige: el usuario pasa por `/mfa` antes de recibir el código. La prueba `PasskeyEvidenceTest` cubre los casos «sin factor», «marcadores» y «método distinto».

## Qué ve el usuario al quedar bloqueado

Si el bloqueo viene del contador global, la pantalla de login (y la de MFA) dicen que se han detectado demasiados intentos fallidos en sus aplicaciones y que la cuenta está bloqueada temporalmente en todas, en vez del mensaje genérico. Para ello el redireccionamiento añade `scope=all`. Prueba: `AuthenticationFiltersTest`.

## Pendiente

Nada pendiente en este documento. El nivel de acceso L1–L3 ya tiene prueba de navegador (`tests/e2e/specs/portal/auth.spec.ts`, perfil `ui-mock`). Véase la [hoja de ruta](HOJA_DE_RUTA.md).
