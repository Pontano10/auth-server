# EXT-06: algoritmos de firma y claims solicitados

- Fecha: 23 de octubre de 2026
- Repositorio: `construk/auth-server`
- Rama: `codex/ext06-algorithm-claims`
- PR: [#54](https://github.com/construk/auth-server/pull/54)

## Resultado

El cliente puede fijar el algoritmo de firma de sus ID tokens y solicitar claims adicionales en el parámetro OIDC estándar `claims`. La negociación respeta la política configurada, el consentimiento y los datos disponibles. Una petición no puede reemplazar los campos de protocolo ni provocar una sustitución silenciosa del algoritmo.

## Firma del ID token

- La configuración administrativa `id_token_signed_response_alg` es por cliente y usa `RS256` como valor predeterminado.
- Se admiten `RS256`, `RS384`, `RS512`, `ES256`, `ES384` y `ES512`. La verificación de la clave exige que esté activa, publicada, descifrable y sea compatible con el tamaño RSA o la curva EC declarados.
- La selección de claves y `id_token_signing_alg_values_supported` en Discovery usan el mismo catálogo de disponibilidad. `RS256` debe permanecer activo aunque algunos clientes usen otro algoritmo.
- La firma vuelve a validar la clave activa. Una clave ausente, ambigua, alterada, no publicada o incompatible produce `temporarily_unavailable`; no se firma con un algoritmo distinto.

## Claims individuales

`claims_parameter_supported` queda en `true`. El perfil permite solicitar `email`, `email_verified`, `name` y `preferred_username`, tanto para `id_token` como para `userinfo`. Cada cliente configura `allowedClaims`; esta allowlist rige las solicitudes individuales y no recorta los resultados que los scopes `profile` y `email` ya autorizan.

El parser limita la petición a 2048 bytes, detecta nombres JSON duplicados, rechaza JSON final sobrante y limita a cuatro claims por destino y ocho valores por claim. Reconoce `essential`, `value` y `values`, compara valores exactamente y valida que coincidan con el tipo conocido de la claim. Los miembros y nombres no reconocidos se ignoran. Sigue siendo obligatorio pedir `openid` y usar scopes válidos y autorizados.

Los claims de `userinfo` se suman a los de los scopes; los de `id_token` se añaden solo cuando se solicitan explícitamente. Los valores ausentes o que no coinciden se omiten, incluso si se marcaron como `essential`, conforme al tratamiento general de OIDC Core. `sub` continúa siendo calculado por el servidor: si se solicita un valor que no coincide, la autenticación falla con `access_denied`. El recibo persistido de consentimiento limita nombre, destino y carácter esencial; los calificadores de valor son específicos de cada petición.

Las peticiones se preservan en PAR, el contexto de autorización, el código y la concesión de refresh. Se vuelven a validar durante consentimiento, canje y refresh contra la configuración actual del cliente. UserInfo conserva los claims autorizados por scopes y añade únicamente los claims individuales pedidos para ese destino. Los claims de identidad de protocolo, audiencia, tiempos, scopes y evidencia de autenticación no pueden ser reemplazados.

## Persistencia y despliegue

`db/schema.sql` incluye `id_token_signed_response_alg`, la allowlist de claims y el estado pedido/consentido. Para una base existente se añade la migración idempotente `db/2026-10-23_ext06_algorithm_claims.sql`. No se desplegó esta migración en staging ni en producción.

## Verificación

En JDK 25, `mvnw.cmd -Dmaven.compiler.fork=true clean verify` terminó correctamente: 936 tests, 0 fallos, 0 errores y 5 omitidos. JaCoCo midió 95,17 % de líneas (8707/9149) y 90,03 % de ramas (4942/5489), por encima del mínimo del 90 %. Se verificó además el diff con `git diff --check`.

La PR ejecuta los checks obligatorios `verify`, `browser`, `security`, `postgresql`, `image` y `e2e`; la fusión se condiciona a que todos queden en verde. No se ha ejecutado la suite de certificación de OpenID Foundation; estas pruebas no equivalen a certificación.

## Alcance y límites

Este perfil admite cuatro claims opcionales y algoritmos asimétricos RSA/EC. No habilita `none`, algoritmos HMAC, el catálogo completo de claims de OIDC, Request Objects JAR ni `request_uri` arbitrarios. Esas capacidades siguen fuera de EXT-06. La disponibilidad anunciada depende de las claves instaladas y activas.

No hubo despliegue ni publicación de release.
