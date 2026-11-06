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
| Intentos fallidos de contraseña y de MFA | Sí | Sí | Sí (vacío hereda) |
| Minutos de bloqueo por contraseña y por MFA | Sí | Sí | Sí (vacío hereda) |
| Caducidad de la contraseña (días, 0 = no caduca) | Sí | Sí | Sí (vacío hereda) |
| MFA obligatorio | Sí (tope) | Sí | Sí (vacío hereda) |
| Email de contacto para bloqueos | Sí | Sí | No |
| Fortaleza de la contraseña (longitud, requisitos) | Sí | No | No |
| Historial de contraseñas | Sí | No (se ignora) | No |
| Duración e inactividad de la sesión | Sí | Sí | Sí (véase [Seguridad de sesión](SESSION_SECURITY.md)) |

El contador de intentos y el bloqueo se guardan **por usuario y aplicación**: fallar en una aplicación no bloquea las demás. Además hay un **contador global por usuario** (véase más abajo) que suma los fallos de todas las aplicaciones.

## Topes globales (guardarraíles)

El nivel global define, en Seguridad › Acceso:

- Intentos fallidos: mínimo y máximo permitidos.
- Minutos de bloqueo: mínimo y máximo permitidos.
- Caducidad máxima en días (0 = sin tope). Con tope, una app o cliente no puede dejar la contraseña sin caducar ni superarlo.
- **Exigir MFA en todas las aplicaciones.** Si está activo, ninguna aplicación ni cliente puede dejar de exigirlo.

Los valores por defecto son permisivos (intentos 1–100, bloqueo 0–10080 min, sin tope de caducidad, MFA no forzado) para no cambiar el comportamiento existente; conviene ajustarlos.

**Cómo se aplican:** al guardar un valor de aplicación o de cliente fuera de los topes, la API responde 400. Si los topes se endurecen después, los valores ya guardados que los rebasen **se ajustan al tope al resolverlos**, sin tocar la base de datos.

## MFA obligatorio

Se exige MFA al iniciar sesión en un cliente cuando lo pide el usuario, el propio cliente (ajuste ya existente), la política del cliente/aplicación o el tope global. Si la aplicación lo exige pero el usuario no tiene un método configurado, se usa el código por correo.

## API

- Global: `GET/PUT /admin/superadmin/security-policy` (campos `guard*` para los topes; nulo conserva el valor).
- Aplicación: `GET/PUT/DELETE /admin/superadmin/apps/{appCode}/security-policy` (`requireMfa`; `pwdHistorySize` se acepta pero se ignora).
- Cliente: `GET/PUT/DELETE /admin/superadmin/clients/{clientId}/security-policy`. Los campos nulos del `PUT` heredan.

Las escrituras exigen step-up de superadministrador. En el portal: Seguridad global (topes), Aplicaciones › Seguridad (aplicación) y la pestaña de seguridad de cada cliente.

## Migración

`apps/auth-server/db/2026-11-06_limites_por_ambito.sql` (idempotente; también en `schema.sql`) añade la tabla `oidc_client_security_policy` y las columnas de topes y `require_mfa`. Las filas existentes quedan sin cambios: ningún cliente sobrescribe nada.

Pruebas: `PolicyScopesTest`, `SecurityPolicyCoverageTest`, `AccessPolicyCoverageTest`.

## Contador global de fallos

Repartir intentos entre varias aplicaciones no evita el bloqueo: cada fallo de contraseña (y cada fallo de MFA) cuenta también contra el usuario, sea cual sea la aplicación. Al llegar al **máximo global de intentos** (el tope superior de «Intentos» en Seguridad › Acceso, 100 por defecto) el usuario queda bloqueado en todas las aplicaciones durante los minutos de bloqueo de la aplicación donde se alcanzó. Un acceso correcto de contraseña (o de MFA) pone a cero el contador correspondiente; los fallos durante un bloqueo no se cuentan y, al caducar, la cuenta empieza de nuevo. Los contadores de contraseña y de MFA son independientes.

Migración: `apps/auth-server/db/2026-11-06_contador_global.sql` (idempotente; también en `schema.sql`) añade cuatro columnas a `oidc_user`. Prueba: `AccountSecurityCoverageTest`.

## Nivel de acceso L1–L3

El portal muestra, en Aplicaciones › Seguridad y en la pestaña de seguridad de cada cliente, el nivel que resulta de los valores **efectivos** (ya resueltos y acotados). No se declara a mano:

- **L1**: solo contraseña, o límites más laxos que los de L2.
- **L2**: MFA obligatorio, 10 intentos o menos (contraseña y MFA) y bloqueo de 5 minutos o más.
- **L3**: lo de L2 con 5 intentos o menos y bloqueo de 15 minutos o más.

Al pasar el ratón sobre el nivel se ve qué falta para el siguiente. Es una estimación, no una certificación (`access-level.ts`).

## Sesión SSO reutilizada y MFA

Cada petición de autorización vuelve a evaluar si la aplicación exige MFA. Una sesión SSO iniciada sin segundo factor (o con otro método distinto del que pide esta aplicación) **no** vale para una aplicación que lo exige: el usuario pasa por `/mfa` antes de recibir el código. La prueba `PasskeyEvidenceTest` cubre los casos «sin factor», «marcadores» y «método distinto».

## Qué ve el usuario al quedar bloqueado

Si el bloqueo viene del contador global, la pantalla de login (y la de MFA) dicen que se han detectado demasiados intentos fallidos en sus aplicaciones y que la cuenta está bloqueada temporalmente en todas, en vez del mensaje genérico. Para ello el redireccionamiento añade `scope=all`. Prueba: `AuthenticationFiltersTest`.

## Pendiente

Prueba E2E del portal para los grupos. El nivel de acceso L1–L3 ya tiene prueba de navegador (`tests/e2e/specs/portal/auth.spec.ts`, perfil `ui-mock`). Véase la [hoja de ruta](HOJA_DE_RUTA.md).
