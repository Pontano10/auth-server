# EXT-02: autenticación de clientes con `private_key_jwt`

- **Fecha:** 2026-10-23
- **Estado:** completado y fusionado. PR #49 de auth-server se fusionó en `9b63f9f`; PR #17 de portal-admin en `cdbd15a`. No se ha desplegado ni publicado una release.
- **Alcance:** `auth-server` y `portal-admin`. No se ha desplegado ni publicado una release.

## Resultado

Cada cliente puede fijar uno de los métodos OAuth/OIDC `client_secret_basic`, `client_secret_post`, `private_key_jwt` o `none`. El método se aplica en los endpoints de token, introspección y revocación. Una petición no puede sustituir silenciosamente el método configurado usando otro tipo de credencial. Las rutas administrativas internas que usan HTTP Basic delegan también en el mismo servicio y siguen limitadas a `client_secret_basic`. Los clientes existentes mantienen el método esperado: Basic si son confidenciales y `none` si son públicos.

Para `private_key_jwt`, el administrador registra una JWKS pública local en el cliente y el algoritmo de firma. El portal no solicita ni muestra la clave privada. Se permiten `RS256`, `PS256` y `ES256`; las claves RSA deben tener al menos 2048 bits y las EC deben usar P-256. El conjunto está limitado a 10 claves y 16 KiB, exige `kid` único y rechaza material privado, claves de cifrado y claves incompatibles con el algoritmo.

El cliente envía `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` y un único JWT como `client_assertion`. Se valida la firma contra el `kid` local, el método y algoritmo registrados, `iss = sub = client_id`, una sola audiencia exacta, `exp` de hasta cinco minutos con 30 segundos de tolerancia de reloj y `jti` obligatorio. `iat` y `nbf`, si aparecen, también se validan. El `jti` se consume una sola vez mediante una escritura independiente en la base compartida; se almacena su huella SHA-256, no el valor original, y Retention elimina las entradas expiradas. Las claves remotas o incluidas en el encabezado del JWT no se consultan.

El descubrimiento publica los métodos y algoritmos admitidos. El esquema incorpora la configuración del cliente y la tabla de replay con índice de expiración y borrado en cascada al eliminar el cliente. La tabla forma parte de `db/schema.sql`, que es el esquema canónico de este proyecto.

La introspección de tokens `client_credentials` también acepta clientes autenticados mediante `private_key_jwt` si su configuración conserva una JWKS válida y un algoritmo registrado; Basic y Post siguen requiriendo el hash del secreto. El test de flujo cubre emisión e introspección para ambos métodos, y la verificación PostgreSQL ejecuta `ClientCredentialsFlowTest`.

## Uso administrativo

En la configuración de clientes del portal:

1. Marca el cliente como confidencial y selecciona `private_key_jwt`.
2. Elige `RS256`, `PS256` o `ES256`.
3. Registra la JWKS que contiene solo claves públicas. Durante una rotación se pueden mantener la clave anterior y la nueva en el mismo conjunto; después de la transición se retira la anterior.
4. Configura el cliente para firmar una assertion nueva por petición. No reutilices un `jti`.

Para cambiar a un método basado en secreto se debe registrar un secreto nuevo. Cambiar a `none` elimina la configuración de secreto y de claves del cliente. El backend vuelve a validar la configuración de la JWKS en cada actualización administrativa.

## Relación con las especificaciones

OpenID Connect Core 1.0 §9.1 y RFC 7523 definen la autenticación `private_key_jwt`, el tipo de assertion, `iss`, `sub`, `aud`, `exp` y el uso de `jti` para impedir reutilización. Core indica que la audiencia debería ser la URL del token endpoint. Para interoperar con ese perfil y con clientes que usan el identificador del servidor, se acepta exactamente una audiencia y debe coincidir con el issuer configurado o con `issuer + /token`; el endpoint es el valor recomendado para clientes OIDC. Se rechazan varias audiencias y cualquier valor externo no registrado. El borrador [draft-ietf-oauth-rfc7523bis-11](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-rfc7523bis-11) proponía exigir únicamente el issuer, pero el ejemplar consultado expiró el 27-09-2026 y no es un RFC publicado, así que no se aplica esa restricción más estrecha.

Se aceptan `typ` ausente, `JWT` o `client-authentication+jwt`: el borrador recomienda el último como señal explícita, pero desaconseja rechazar clientes que todavía no lo envíen. Se rechazan otros parámetros JOSE y pistas de claves externas para evitar selección de claves no registrada.

Referencias normativas: [OpenID Connect Core 1.0, §9](https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication) y [RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523).

## Verificación y límites

La cobertura incluye métodos de autenticación incompatibles, claves ausentes o no permitidas, algoritmos RSA-PSS/RSA/ECDSA, claims inválidos, replay, expiración, actualización administrativa, JWKSets con material privado o formato malformado y persistencia de replay. Una ejecución PostgreSQL detectó que los fixtures actualizaban clientes antiguos con método nulo; `@PreUpdate` aplica el mismo valor por defecto que `@PrePersist` y el gate volvió a pasar.

Verificaciones locales completadas el 2026-10-23:

- JDK Temurin 25.0.4.1: `mvnw -B -ntp -Psecurity-audit clean verify spotbugs:spotbugs`, 862 tests, 0 fallos, 0 errores y 5 omitidos; JaCoCo cumplió sus mínimos y SpotBugs terminó correctamente.
- PostgreSQL 18.6, esquema canónico y usuario de aplicación sin privilegios de superusuario: 383 tests, 0 fallos, 0 errores ni omisiones.
- Portal: Prettier, typecheck, lint, 73 tests en 16 ficheros, build de producción y contrato frontend/backend pasaron; Playwright E2E, 17 pasaron y 6 quedaron omitidos; `npm audit` reportó 0 vulnerabilidades.
- El primer E2E de PR #49 reveló que la semilla de `auth-e2e` omitía el método de autenticación de clientes confidenciales y dependía del valor predeterminado `none`; el servidor rechazó correctamente su HTTP Basic. El [PR #29 de auth-e2e](https://github.com/construk/auth-e2e/pull/29), fusionado como `b819a3e`, declara `client_secret_basic` para clientes confidenciales y `none` para los públicos cuando el esquema ofrece esa columna, y conserva compatibilidad con esquemas anteriores. Sus checks `repository`, `e2e / e2e` y `verified` pasaron.
- Checks del PR #17 del portal pasaron (`verified`, `verify`, `repository`, `image` y `e2e`); el check opcional `notify-e2e` se omitió. En PR #49 pasaron `verify` (13m37s), `browser` (16m47s), `security`, `postgresql` (7m58s), `image` y el E2E repetido (2m39s) con la semilla actualizada; el check opcional `notify-e2e` se omitió.
- `git diff --check` pasó en ambos repositorios.

La implementación y sus pruebas no constituyen certificación OpenID Connect. Las ramas base #47 y #48 y EXT-02 están integradas en `main`. El cierre del servidor está en el commit `9b63f9f4127d2a3af4861471b73af40e4c99f6c7`; el del portal, en `cdbd15a7e1a9cec934a588364e9cb1a48dcbfe5a`. No se ha desplegado ni publicado una release.
