# ADR 0006: aceptación de revocación en consumidores independientes

Fecha: 2026-10-15. Estado: aceptado y verificado en SES-06. Continúa el [contrato de latencia de BAS-04](0003-perfil-oidc-politicas-y-limites.md) y la [administración de sesiones SES-04](0005-api-sesiones-y-portal.md).

## Alcance de la aceptación

La JVM del OP ya probaba revocación, carreras y vida efectiva de concesiones sobre H2 y MariaDB. SES-06 añade un resource server de prueba en **otro proceso Node**, con `oauth4webapi` 3.8.8 y solicitudes HTTP a metadata, JWKS e introspección. Se compara su PID con los del OP y del worker Playwright. No importa servicios del emisor, comparte sus repositorios ni consulta su base. El código se conserva en `e2e/consumer`; no es un modo de producción de auth-rs-lib.

El cliente confidencial del consumidor solo tiene la audiencia `CONSUMER_API`; las concesiones del navegador para esa API pertenecen a una aplicación distinta de GLOBAL. El usuario de prueba tiene un rol lector de esa aplicación. Las respuestas del consumidor exigen scope `profile` y ese rol; los roles globales no pasan a su instantánea. Un bearer administrativo de otra audiencia tampoco se convierte en un acceso válido por enviarlo a introspección.

## Contratos contrastados

| Perfil del consumidor de prueba | Comportamiento exigido |
| --- | --- |
| JWT local | Firma RS256 mediante JWKS público, `typ=at+jwt`, issuer, audiencia y tiempos comprobados por la biblioteca independiente. Autoriza la instantánea de scopes/roles hasta la caducidad y tolerancia del consumidor |
| Introspección por petición | OPAQUE/JWT, access tokens exclusivamente. Sin caché positiva; la petición siguiente a la confirmación del cierre se deniega |
| Caché ordinaria explícita | Entrada positiva con TTL de prueba de 20 s; vencimiento `min(inicioConsulta + TTL, exp)`. No prolonga entradas caducadas ante fallo de red, error o respuesta inactiva |

Los tres modos tienen rutas y decisiones separadas en la fixture. La comprobación online no utiliza ni modifica una entrada positiva del modo con caché. Es una separación para contrastar sus ventanas, no una prescripción de ofrecer los tres perfiles sobre la misma ruta en una API real. No se añade caché al servidor OIDC, a UserInfo ni a sus APIs administrativas.

Para JWT, la ventana después del commit sigue siendo `max(0, exp - commit) + tolerancia`; el proveedor no puede invalidar remotamente una firma ya emitida mediante una escritura de base de datos. Con el techo por defecto de 300 s y tolerancia admitida de 60 s, la cota conservadora desde emisión es 360 s. Los tokens que tienen un TTL de cliente inferior mantienen la cota inferior correspondiente. La caché de JWKS de la biblioteca no es una caché de estado de bearer y no informa de revocaciones.

El proceso de prueba solo escucha en loopback. El padre configura reloj, audiencia/issuer esperados, algoritmo permitido y fallos de transporte mediante IPC, sin endpoint HTTP de control. Las consultas tienen timeout, destino limitado al origen del OP y no siguen redirects. Los detalles de errores y credenciales no se devuelven en las respuestas del recurso.

## Matriz y evidencia

Se prueban OPAQUE/JWT con y sin refresh, concesiones simultáneas del mismo cliente y revocación selectiva. Solo la familia alcanzada pierde validación online y posibilidad de refresh. El JWT correctamente firmado conserva la aceptación local dentro de su ventana. Los casos negativos rechazan ID tokens, refresh, firma manipulada, issuer/audiencia/algoritmo distintos y permisos insuficientes.

El límite del JWT se contrasta con tolerancia cero y 60 s en puntos anteriores y exactos a `exp + tolerancia`. La caché se comprueba justo antes y en su TTL, con revocación y con caída de introspección. Esos bordes usan reloj controlado únicamente en el consumidor. Dos pruebas adicionales usan reloj real y access tokens de 3 s para comprobar que una caché de 20 s nunca supera `exp`. No se presenta una simulación de reloj como medición de propagación entre servidores desplegados.

Los helpers OAuth de navegador se comparten entre las ocho regresiones anteriores y los once casos nuevos. La matriz reutiliza una autenticación SSO válida y crea nuevas concesiones por caso; evita agotar los 20 intentos de login/minuto de la protección existente sin modificar ese límite. Cada caso crea y destruye su propio proceso consumidor. Se preservan los controles de PKCE, state, consentimiento, CSRF, MFA, aislamiento y reutilización de refresh de la suite previa.

El portal real se ejecuta por separado en modos OPAQUE y JWT. La prueba comprueba el formato del token recibido; no considera suficiente una variable de entorno. Los informes se conservan como `playwright-server.json` y `playwright-server-jwt.json`, sin sobrescribir la aceptación de un modo con el otro.

El runner coordinado exige ambos informes, las siete pruebas del recolector y el resumen de los once casos en procesos distintos. Un informe ausente, incompleto, fallido o con PID compartido impide aprobar. El inventario de fuentes incluye también scripts/E2E y el audit npm comprueba las dependencias del consumidor de prueba. Los resultados definitivos están en el [informe de avance de SES-06](../history/PLAN_ACCION_AVANCE_SES06_2026-10-15.md).

## Límites que permanecen en sus tareas

Esta aceptación cubre el comportamiento observable de revocación de bearer. No entrega la autoconfiguración ni los ejemplos desplegables de SDK-01/02/03/04; el TTL y los roles/políticas de esa biblioteca mantienen sus criterios pendientes. Tampoco sustituye el RP independiente de OID-02, el perfil/suite oficial de OID-01, una prueba de staging HTTPS o de varias instancias. BAS-03 conserva pendiente su ejecución en la forja real; por eso esta entrega no basta para cerrar G1.

Fuentes primarias: [RFC 7009, sección 3](https://www.rfc-editor.org/rfc/rfc7009.html#section-3), [RFC 9068, sección 4](https://www.rfc-editor.org/rfc/rfc9068.html#section-4) y [validador oauth4webapi](https://github.com/panva/oauth4webapi/blob/main/docs/functions/validateJwtAccessToken.md). Las capacidades del producto se afirman según código y ejecuciones locales, sin declarar certificación.
