# Changelog

## 0.2.1 — sin publicar

- DPoP (RFC 9449): `BearerAuthenticationManager` exige la prueba DPoP a los tokens con `cnf.jkt` y rechaza los ligados presentados como `Bearer`; nuevo `DpopBearerTokenResolver` para leer `Authorization: DPoP`. Sin cambios para tokens al portador.
- Cliente de la API de administración por máquina (P2.23): `MachineAdminClient` (personas, roles, invitaciones, sincronización del catálogo y grupos de una aplicación) con un token `client_credentials` por scope, guardado hasta 30 s antes de caducar y descartado tras un `401`; errores como `AuthServerApiException` con el código estable de la API y `Retry-After`. Cada identificador viaja como un único segmento de ruta. No admite tokens ligados con DPoP. Aditivo: no cambia nada de lo existente.
- Ayudante de la API de cuenta (P2.27): `AccountApiClient` cambia el token de la persona por uno de cuenta (Token Exchange, RFC 8693), lee y sustituye el perfil (sin enviar el teléfono si no se indica, así se conserva), lista y cierra sesiones, lista y retira permisos de la propia aplicación, y construye el enlace a las acciones de seguridad con vuelta (`/account/actions/{acción}`). Errores comunes en `AuthServerApiException`.
- Redirecciones por máquina (P2.31): `MachineAdminClient.getRedirects`, `addRedirect` y `removeRedirect` (scope `clients.redirects`); la dirección viaja codificada en la consulta. Aditivo.
- Invitar a un correo que ya tiene cuenta (P2.29, AFORIA AF-9): `MachineAdminClient.invite(email, role, allowExisting)`; con `true`, la respuesta es la misma tenga o no cuenta el correo y la persona acepta el rol en su propia cuenta. `invite(email, role)` sigue igual. Aditivo.
- Multigrupo (P2.22): `VerifiedBearer.activeGroup()`, `groups()` y `activeGroupDetails()` leen el grupo activo del `scope` y sus atributos del claim `urn:construk:auth:groups:v1`, para elegir el pool de datos desde el token validado.

## 0.2.0 — 2026-10-19

- Contrato de integración (SDK-01): modos bearer `NONE`/`INTROSPECTION`/`JWT` con configuración validada al arrancar (`auth.server.bearer.*`), y contratos `BearerTokenValidator`, `EndpointPolicySource` y `ResourceOwnershipCheck`. Sin cambio de comportamiento con la configuración por defecto.
- Validación bearer (SDK-02): `IntrospectionBearerTokenValidator`, `JwtBearerTokenValidator` y `BearerAuthenticationManager` para `oauth2ResourceServer`, creados automáticamente al elegir un modo. Nuevas dependencias: `spring-security-oauth2-resource-server` y `spring-security-oauth2-jose`.
- Authorities y cachés (SDK-03): `AuthorityResolver` (scopes y roles de la aplicación, nunca `ROLE_GLOBAL_*` ajenos ni el claim libre `authorities`), caché opcional y acotada de introspección (`introspection-cache-ttl`, máx. 5 min) y `policy-cache-ttl` limitado a 1 h.

## 0.1.0 — 2026-10-17

- Primera versión publicada en Maven Central: `es.construk.security:auth-rs-lib`.
