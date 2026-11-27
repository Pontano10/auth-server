# Contrato de integración de resource servers (SDK-01)

Estado: aceptado el 2026-10-19. Validación implementada en SDK-02; authorities y cachés en SDK-03; consumidores de ejemplo en SDK-04.

## Tres pasos separados

Cada petición protegida pasa por tres decisiones independientes. Ninguna sustituye a otra.

| Paso | Contrato | Responsable | Fallo |
| --- | --- | --- | --- |
| 1. ¿Es un access token válido para mí? | `BearerTokenValidator` → `VerifiedBearer` | biblioteca (SDK-02) o la aplicación en modo `NONE` | 401 |
| 2. ¿La ruta permite a este llamante? | `EndpointPolicySource` (`EndpointPolicyClient`) + `DynamicAuthConfigurer` | biblioteca | 403 |
| 3. ¿Puede actuar sobre este recurso concreto? | `ResourceOwnershipCheck<R>` | aplicación | 403/404 |

`VerifiedBearer` no lleva permisos: identifica sujeto, cliente, audiencias, scopes y caducidad. Pasar las políticas de ruta no implica propiedad del recurso.

## Modos bearer (`auth.server.bearer.mode`)

| Modo | Acepta | Revocación | Necesita |
| --- | --- | --- | --- |
| `NONE` (por defecto) | lo que configure la aplicación | según la aplicación | nada; comportamiento 0.1.x |
| `INTROSPECTION` | access tokens opacos y JWT; Auth Server solo activa access tokens | inmediata | `client-id`/`client-secret` del cliente confidencial de la audiencia |
| `JWT` | solo JWT `typ=at+jwt` (RFC 9068), firmados con un algoritmo asimétrico permitido, del issuer exacto y con la audiencia configurada en `aud` | al caducar (Auth Server limita la vida a 5 min por defecto, máx. 60 min) | JWKS del issuer |

En `JWT` se rechazan tokens opacos, ID tokens (`typ=JWT`), refresh tokens, `alg=none`, HMAC y algoritmos fuera de la lista. Elegir `JWT` exige que Auth Server emita JWT para esa aplicación (`access-token-format`).

## Configuración validada

```yaml
auth:
  server:
    issuer: https://auth.example/auth-server
    audience: orders-api
    client-id: ${AUTH_CLIENT_ID}
    client-secret: ${AUTH_CLIENT_SECRET}
    bearer:
      mode: JWT                    # NONE | INTROSPECTION | JWT
      audience: orders-api         # opcional; por defecto auth.server.audience
      jwt-algorithms: [RS256, ES256, PS256]
      jwks-uri:                    # opcional; por defecto jwks_uri del discovery
      introspection-uri:           # opcional; por defecto {issuer}/introspect
      clock-skew: 60s              # 0..5m
      application: ORDERS          # opcional; solo se aceptan roles ROLE_ORDERS_*
      introspection-cache-ttl: 0s  # 0..5m; 0 = preguntar en cada petición
      introspection-cache-max-entries: 10000
```

`AuthProperties.resolveBearer()` produce un `BearerSettings` inmutable y el bean `authBearerSettings` hace fallar el arranque si:

- falta el issuer o la audiencia, o el issuer no es HTTPS (HTTP solo en loopback);
- `INTROSPECTION` no tiene cliente confidencial;
- `JWT` lista un algoritmo simétrico, `none` o ninguno;
- el endpoint de introspección o el JWKS está fuera del origen del issuer;
- `clock-skew` es negativo o mayor de 5 minutos.

## Matriz de compatibilidad

Esta tabla expresa el alcance previsto de compatibilidad; no prueba todas las combinaciones. La validación de un consumidor independiente y de cada combinación de versiones sigue pendiente en SDK-01.

| auth-rs-lib | Java | Spring Boot | Spring Security | Auth Server |
| --- | --- | --- | --- | --- |
| 0.1.x | 21+ | 4.0.x, 4.1.x | 7.x | cualquier versión con `/audiences/{aud}/endpoint-policies` |
| 0.2.x (SDK-01…03) | 21+ | 4.0.x, 4.1.x | 7.x | `main` desde 2026-10-19: `/introspect` solo activa access tokens; JWT `at+jwt` |

La biblioteca compila con Java 21 (baseline declarado) aunque Auth Server use Java 25. Spring Boot se gestiona como BOM de compilación; la aplicación aporta su propia versión dentro de la matriz.

## Uso (SDK-02)

Con `auth.server.bearer.mode` en `INTROSPECTION` o `JWT`, `AuthRsConfiguration` publica un `BearerTokenValidator` y un `BearerAuthenticationManager`:

```java
@Bean
SecurityFilterChain api(HttpSecurity http, EndpointPolicyClient policies,
    BearerAuthenticationManager bearer) throws Exception {
  return http
      .authorizeHttpRequests(authz -> {
        authz.requestMatchers("/health").permitAll();
        DynamicAuthConfigurer.applyRules(authz, policies);
      })
      .oauth2ResourceServer(o -> o.authenticationManagerResolver(req -> bearer))
      .build();
}
```

El principal es el `VerifiedBearer`; las authorities salen de `AuthorityResolver` (ver abajo). Un token rechazado responde 401 `invalid_token`.

- `INTROSPECTION` llama a `/introspect` con el cliente confidencial (sin redirecciones, timeouts finitos) y exige `active=true`. Si el OP falla o no responde, el token se rechaza.
- `JWT` usa `NimbusJwtDecoder` de Spring Security (`spring-security-oauth2-jose`): firma con los algoritmos configurados, `typ=at+jwt` y JWKS del origen del issuer (configurado o tomado del discovery, cuyo `issuer` debe coincidir).
- Ambos modos aplican después las mismas comprobaciones: `iss` exacto, audiencia en `aud`, `exp` obligatorio, `nbf`/`iat` no futuros (con `clock-skew`) y `client_id` presente.

### Tokens ligados con DPoP (RFC 9449)

Si un cliente exige DPoP en Auth Server, sus tokens llevan `cnf.jkt` y `BearerAuthenticationManager` solo los acepta con `Authorization: DPoP <token>` y una cabecera `DPoP` válida para esa petición (`htm`, `htu` con la URL pedida, `ath` y la misma clave). Un token ligado presentado como `Bearer` y un token sin ligar presentado como `DPoP` se rechazan con 401. Para leer el esquema `DPoP`, instala el resolvedor:

```java
.oauth2ResourceServer(o -> o
    .bearerTokenResolver(new DpopBearerTokenResolver())
    .authenticationManagerResolver(req -> bearer))
```

Sin el resolvedor todo sigue igual para los tokens al portador. Detrás de un proxy, la URL que ve la aplicación debe ser la pública (`server.forward-headers-strategy`), porque se compara con `htu`. El SDK Java 8 rechaza los tokens ligados.

## Authorities (SDK-03)

`AuthorityResolver` no amplía permisos:

- Cada scope concedido se convierte en `SCOPE_<scope>`.
- Los roles se leen de `roles` (introspección) o de `urn:construk:auth:authorization:v1.roles` (JWT). Auth Server ya los limita a la aplicación de la audiencia del token.
- Solo se conserva un rol bien formado (`ROLE_<APP>_<rol>`). Con `application`, únicamente `ROLE_<application>_*`. Sin ella, nunca `ROLE_GLOBAL_*`; una API de la aplicación GLOBAL debe declararlo con `application: GLOBAL`.
- El claim libre `authorities` se ignora.

## Cachés y retrasos máximos (SDK-03)

| Qué | Configuración | Retraso máximo de revocación o cambio | Ante un fallo |
| --- | --- | --- | --- |
| Estado del token, `INTROSPECTION` | `introspection-cache-ttl` (0 por defecto, máx. 5 min); nunca más allá de `exp`; acotada por `introspection-cache-max-entries` | el TTL configurado | no se cachea; el token se rechaza |
| Estado del token, `JWT` | ninguna | la vida del token (Auth Server: 5 min por defecto, máx. 60) | firma o claims inválidos: rechazo |
| Claves JWKS | caché de Nimbus | rotación: la nueva clave se descarga al ver un `kid` desconocido | sin claves no se valida nada |
| Políticas de ruta | `policy-cache-ttl` (5 min por defecto, máx. 1 h; arranque fallido por encima) | el TTL | denegación cacheada; un grant no sobrevive a su TTL |

Las cachés son independientes y observables: `IntrospectionBearerTokenValidator.cacheSize()` y `EndpointPolicyClient.snapshotTakenAt()`. La caché de introspección guarda resúmenes SHA-256, nunca el token.

Decisión: la biblioteca se apoya en el soporte de resource server de Spring Security y en Nimbus para la criptografía; las reglas propias se limitan a los claims, compartidos por ambos modos.
