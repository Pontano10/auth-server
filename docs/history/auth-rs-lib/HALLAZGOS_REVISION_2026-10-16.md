# Hallazgos pendientes de revalidar — 2026-10-16

Build `./mvnw verify`: 16 tests en verde. Revalidar cada punto.

- [ ] **Repositorio sin commits.** Todo el código está solo en disco.
- [ ] **Fuga de credenciales.** `AuthRsConfiguration` publica un `RestTemplate` como bean normal con
  `BasicAuthenticationInterceptor` (client-secret). Si la app consumidora inyecta `RestTemplate` por tipo,
  enviará el secreto a cualquier host.
- [ ] **`useLastKnownGoodOnError` no actúa vía `currentRules()`.** `EndpointPolicyClient`: al expirar el
  TTL, `fallbackRules` ya considera caducado el snapshot → un fallo puntual deniega todo durante el TTL
  completo (5 min).
- [ ] **Bloqueo durante el refresco.** `currentRules()` es `synchronized` y hace la llamada HTTP dentro;
  todas las peticiones esperan hasta 7 s (connect + read).
- [ ] Menores: `AuthProperties.allowedOrigins` sin uso; `failClosed=false` sigue denegando todo
  (confuso); patrones reanalizados en cada petición (`DynamicAuthConfigurer.allows`);
  `.tmp-security-pentest.log` no ignorado en `.gitignore`.

Contrato con auth-server (`/audiences/{aud}/endpoint-policies`) verificado: mismo DTO, orden por
especificidad, primera coincidencia.
