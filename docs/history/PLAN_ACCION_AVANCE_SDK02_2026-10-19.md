# Avance SDK-02: validación bearer segura

Fecha: **19 de octubre de 2026**. Estado: **SDK-02 completada**.

## Entrega (auth-rs-lib #7)

- `INTROSPECTION`: consulta `/introspect` con el cliente confidencial, sin redirecciones y con
  timeouts finitos; exige `active=true` y rechaza el token si el OP falla.
- `JWT`: `NimbusJwtDecoder` de Spring Security con los algoritmos asimétricos configurados,
  `typ=at+jwt` y JWKS en el origen del issuer (configurado o del discovery, cuyo `issuer` debe coincidir).
- Ambos modos comparten las comprobaciones de claims: `iss` exacto, audiencia, `exp` obligatorio,
  `nbf`/`iat` no futuros con `clock-skew` y `client_id`.
- `BearerAuthenticationManager` integra cualquiera de los dos en `oauth2ResourceServer`; los beans
  solo existen si se elige un modo, así que `NONE` no cambia nada.
- Pruebas: ID tokens, otra clave, HMAC, otro algoritmo, otra audiencia o issuer, caducados,
  tokens opacos en modo JWT, `jwks_uri` ajeno en el discovery y fallos del OP.

## Pendiente

- SDK-03: authorities (hoy, el claim `authorities` tal cual) y límites de caché.
- SDK-04: consumidores independientes; el resource server de auth-e2e aún usa su introspector propio.
