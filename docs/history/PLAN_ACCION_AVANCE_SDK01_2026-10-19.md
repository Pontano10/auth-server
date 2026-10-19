# Avance SDK-01: modos bearer y contratos de integración

Fecha: **19 de octubre de 2026**. Estado: **SDK-01 completada**.

## Entrega (auth-rs-lib #6)

- `auth.server.bearer.mode`: `NONE` (por defecto, sin cambio para consumidores 0.1.x),
  `INTROSPECTION` (opacos y JWT, revocación inmediata, cliente confidencial obligatorio) y `JWT`
  (solo `typ=at+jwt`, algoritmos asimétricos, issuer exacto y audiencia configurada).
- La configuración se valida al arrancar: audiencia obligatoria, endpoints en el origen del issuer
  y HTTPS (HTTP solo en loopback), sin HMAC ni `none`, `clock-skew` entre 0 y 5 minutos.
- Tres contratos separados: `BearerTokenValidator` → `VerifiedBearer` (sin permisos),
  `EndpointPolicySource` (lo implementa `EndpointPolicyClient`) y `ResourceOwnershipCheck`.
- [docs/INTEGRATION_CONTRACT.md](https://github.com/construk/auth-rs-lib/blob/main/docs/INTEGRATION_CONTRACT.md)
  con modos, pasos y matriz de compatibilidad (Java 21+, Spring Boot 4.0/4.1, Spring Security 7).

## Pendiente

- SDK-02 implementa los validadores y decide si se apoyan en
  `spring-security-oauth2-resource-server`.
