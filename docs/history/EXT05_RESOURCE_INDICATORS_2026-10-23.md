# EXT-05: Resource Indicators (RFC 8707)

Fecha: 23 de octubre de 2026
Repositorio: `construk/auth-server`
Rama: `codex/ext05-resource-indicators`
PR: [#53](https://github.com/construk/auth-server/pull/53)

## Resultado

Se añade un perfil deliberadamente acotado de Resource Indicators: un token puede representar un solo recurso indicado por una URI absoluta. El servidor valida el parámetro `resource`, lo compara de forma exacta con los recursos asignados al cliente y mantiene el binding durante autorización, canje del código, refresh y `client_credentials`.

No se afirma soporte completo de RFC 8707. En concreto, no se admiten varios parámetros `resource` ni varios recursos por token, y no se traducen URIs a audiencias abstractas heredadas. Esta delimitación se refleja en `OIDC_CONFIGURATION.md` y evita anunciar una capacidad que la implementación no ofrece.

## Reglas implementadas

- Una URI debe ser absoluta y cumplir la sintaxis RFC 3986; se rechazan espacios, caracteres no ASCII, fragmentos y valores de más de 255 caracteres. La forma exacta se conserva para verificar la asignación, sin normalizaciones o aliases implícitos.
- El cliente solo puede pedir una URI registrada en sus audiencias. Cuando tiene varias audiencias asignadas, debe elegir explícitamente una para iniciar una autorización o emitir credenciales de cliente.
- El código de autorización queda vinculado al recurso elegido. En el canje puede omitirse `resource` para conservar la selección original o repetirse exactamente; no puede sustituirse.
- En refresh se puede omitir el parámetro o repetir el recurso original. Un cambio se rechaza. Si se retira del cliente una asignación URI, el refresh asociado deja de estar autorizado.
- `client_credentials` emite un único recurso y también requiere selección explícita ante varias opciones. Se mantienen sin cambios las audiencias abstractas existentes.
- Los parámetros duplicados y los valores vacíos/malformados se procesan como errores OAuth controlados (`invalid_request` o `invalid_target`, según la causa); las pruebas confirman que no se emiten tokens ante errores.

## Verificación

En JDK 25, `mvnw.cmd clean verify` terminó correctamente: 906 tests, 0 fallos, 0 errores y 5 omitidos. JaCoCo midió 95,32 % de cobertura de líneas (8306/8714) y 90,05 % de ramas (4698/5217), por encima del gate del 90 %.

También pasó el conjunto dirigido `OidcComplianceTest`, `TokenExchangeCoverageTest` y `ResourceIndicatorsTest`: 55 tests, sin fallos, errores ni omisiones. El diff pasó `git diff --check`. La suite completa del PR ejecuta además verificación, PostgreSQL, navegador, seguridad, imagen y E2E; sus resultados se consultan en [los checks del PR #53](https://github.com/construk/auth-server/pull/53).

## Cierre y límites

El PR #53 se fusionó después de que todos los checks requeridos quedaran verdes. EXT-05 queda cerrada y EXT-06 es la siguiente tarea de implementación. No se desplegó el servicio ni se publicó una release.

La emisión sigue limitada a una audiencia por token. Este trabajo no implementa la matriz completa de recursos RFC 8707, aliases, negociación de múltiples recursos ni cambios en la configuración de JWT/OPAQUE. Las audiencias abstractas continúan operando con la semántica previa.
