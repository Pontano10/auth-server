# Changelog

## 0.1.1 — sin publicar

- Contrato de integración (SDK-01): modos bearer `NONE`/`INTROSPECTION`/`JWT` con configuración validada al arrancar (`auth.server.bearer.*`), y contratos `BearerTokenValidator`, `EndpointPolicySource` y `ResourceOwnershipCheck`. Sin cambio de comportamiento con la configuración por defecto.
- Validación bearer (SDK-02): `IntrospectionBearerTokenValidator`, `JwtBearerTokenValidator` y `BearerAuthenticationManager` para `oauth2ResourceServer`, creados automáticamente al elegir un modo. Nuevas dependencias: `spring-security-oauth2-resource-server` y `spring-security-oauth2-jose`.

## 0.1.0 — 2026-10-17

- Primera versión publicada en Maven Central: `es.construk.security:auth-rs-lib`.
