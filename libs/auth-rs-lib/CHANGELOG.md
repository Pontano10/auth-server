# Changelog

## 0.2.1 — sin publicar

- DPoP (RFC 9449): `BearerAuthenticationManager` exige la prueba DPoP a los tokens con `cnf.jkt` y rechaza los ligados presentados como `Bearer`; nuevo `DpopBearerTokenResolver` para leer `Authorization: DPoP`. Sin cambios para tokens al portador.

## 0.2.0 — 2026-10-19

- Contrato de integración (SDK-01): modos bearer `NONE`/`INTROSPECTION`/`JWT` con configuración validada al arrancar (`auth.server.bearer.*`), y contratos `BearerTokenValidator`, `EndpointPolicySource` y `ResourceOwnershipCheck`. Sin cambio de comportamiento con la configuración por defecto.
- Validación bearer (SDK-02): `IntrospectionBearerTokenValidator`, `JwtBearerTokenValidator` y `BearerAuthenticationManager` para `oauth2ResourceServer`, creados automáticamente al elegir un modo. Nuevas dependencias: `spring-security-oauth2-resource-server` y `spring-security-oauth2-jose`.
- Authorities y cachés (SDK-03): `AuthorityResolver` (scopes y roles de la aplicación, nunca `ROLE_GLOBAL_*` ajenos ni el claim libre `authorities`), caché opcional y acotada de introspección (`introspection-cache-ttl`, máx. 5 min) y `policy-cache-ttl` limitado a 1 h.

## 0.1.0 — 2026-10-17

- Primera versión publicada en Maven Central: `es.construk.security:auth-rs-lib`.
