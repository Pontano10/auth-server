# EXT-01: client_credentials para identidades de servicio

Estado: implementación preparada para revisión en la rama `codex/ext01-client-credentials`. No se ha publicado un release ni desplegado el cambio.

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

## Límites y siguiente paso

La selección `resource` actual elige una sola audiencia configurada y admite identificadores internos. No es soporte completo de RFC 8707: no acepta varios indicadores ni valida URI absoluta; esa formalización sigue en EXT-05. Un consumidor que valida JWT localmente no observa revocación inmediata y debe respetar el TTL; la introspección online aplica los cambios en la siguiente consulta.

EXT-01 permanece en curso hasta la revisión y fusión del cambio. No se publica un release como parte de esta iteración.
