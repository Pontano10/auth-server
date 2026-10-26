# EXT-01: client_credentials para identidades de servicio

Estado: fusionado mediante la [PR #48](https://github.com/construk/auth-server/pull/48) en `0f565a582240e71d4d631784ca8281ea5ddaa4eb`. Los checks `verify`, `browser`, `security`, `postgresql`, `image` y `e2e` pasaron; `notify-e2e` se omitió por la condición del PR. No se ha publicado un release ni desplegado el cambio.

## Cambio

- Se añadió un principal de servicio persistido por separado de los usuarios y las familias de autorización humana. El grant solo funciona para clientes confidenciales con `client_credentials` habilitado expresamente.
- La solicitud requiere scopes permitidos y una audiencia asignada al cliente. `openid`, `offline_access`, scopes duplicados, recursos no asignados y selecciones ambiguas se rechazan. No se crea un scope predeterminado.
- La política existente resuelve `OPAQUE` o `JWT` con herencia cliente → aplicación → global. Ambos formatos conservan el digest del token. JWT usa el perfil `at+jwt`, `sub=client_id`, issuer, audiencia, tiempos, `jti`, `client_id` y scopes.
- No se emiten ID tokens ni refresh tokens ni se copian roles o claims de usuario. Introspección vuelve a comprobar concesión y permisos actuales; RFC 7009 permite revocar solo al cliente propietario. Retención elimina las credenciales expiradas según el periodo configurado.
- Discovery anuncia el grant OAuth. La configuración y los consumidores tienen una guía en `docs/CLIENT_CREDENTIALS.md`.

## Verificación

- JDK 25, `mvnw -B -ntp clean verify`: 833 tests, 0 fallos, 0 errores, 5 omitidos; JaCoCo 96,37 % de líneas y 90,16 % de ramas, cumpliendo el gate de 90 %.
- `scripts/verify_postgresql.ps1`: 381 tests sobre PostgreSQL 18.6 aislado, 0 fallos y 0 omitidos. Incluye los 9 casos de `ClientCredentialsFlowTest`; el script elimina el contenedor efímero al finalizar.
- `mvnw -B -ntp -Psecurity-audit spotbugs:spotbugs` y `scripts/check_static_analysis.py target/spotbugsXml.xml`: 361 observaciones registradas, 0 hallazgos P1 sin revisar.
- `git diff --check`: sin errores.

## Seguimiento de la prueba de clúster

La primera ejecución de CI pasó `security`, `verify` y `postgresql`, pero falló en el escenario de clúster antes de la primera petición: `node-a` terminó con código 137 y `OOMKilled=true` bajo su límite de 2,5 GiB; `node-b` permaneció activo alrededor de 525 MiB. El host tenía memoria disponible, por lo que el límite del contenedor es la evidencia directa; los logs no determinan por sí solos la causa del consumo.

El fixture E2E codificaba con Argon2 la misma contraseña desechable para 14 cuentas. Ahora calcula esa huella una sola vez y la reutiliza, reduciendo trabajo de inicialización sin alterar las cuentas ni el comportamiento de la aplicación. Es una mitigación de presión de recursos, no una causa raíz confirmada. También se eliminaron SAN duplicados al generar el certificado local del clúster.

La nueva ejecución requerida de CI pasó el clúster completo: visibilidad de revocación cruzada en 68 ms, failover ante pérdida de nodo en 4.025 s y recuperación tras reiniciar PostgreSQL en 3.040 s. Los tres resultados cumplen los objetivos de staging (≤1 s, ≤30 s y ≤30 s). Playwright también completó los escenarios de caída de PostgreSQL, rotación gradual de claves y recuperación de sesión. La suite local de clúster en Windows no llegó a Playwright por incompatibilidades de shell, rutas y Node/Docker; esos intentos no se contabilizan como pruebas satisfactorias.

## Límites y siguiente paso

La selección `resource` actual elige una sola audiencia configurada y admite identificadores internos. No es soporte completo de RFC 8707: no acepta varios indicadores ni valida URI absoluta; esa formalización sigue en EXT-05. Un consumidor que valida JWT localmente no observa revocación inmediata y debe respetar el TTL; la introspección online aplica los cambios en la siguiente consulta.

EXT-01 queda completada en GitHub. La implementación no ofrece soporte completo de RFC 8707; ese alcance sigue pendiente en EXT-05. No se publica un release como parte de esta iteración.
