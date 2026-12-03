# Auth Resource Server Library

Biblioteca Java 25 / Spring Security 7 para obtener y aplicar políticas de rutas desde Auth Server. El módulo declara Spring Boot 4.1.2 y Jackson 3.1.7 para su compilación.

Para aplicaciones Java 8 (Spring 5, `javax.servlet`) existe un [artefacto alternativo](../auth-rs-lib-java8/README.md). Elegir un solo artefacto por consumidor.

## Compilación

```powershell
.\mvnw.cmd -B -ntp verify
```

La suite verifica la deserialización HTTP real de políticas, autenticación Basic, validación de URI, revocación de cache y decisiones de acceso. No requiere el servidor de autenticación ni una conexión de red.

La verificación de este módulo cubre sus contratos locales; no certifica el proveedor OpenID Connect, la integración completa de una aplicación consumidora ni la conformidad OWASP ASVS del sistema desplegado. Esta biblioteca aplica políticas de rutas y no sustituye la validación del bearer, la audiencia ni la autorización sobre cada recurso. El 22-10-2026, `mvnw clean verify` pasó con JDK 25 y compilación `--release 21` (48 pruebas, sin fallos ni omitidas).

## Configuración

```yaml
auth:
  server:
    issuer: https://auth.example/auth-server
    client-id: ${AUTH_CLIENT_ID}
    client-secret: ${AUTH_CLIENT_SECRET}
    audience: example-api
    connect-timeout: 2s
    read-timeout: 5s
    policy-cache-ttl: 5m
    use-last-known-good-on-error: true
    fail-closed: true
```

El cliente confidencial debe pertenecer a la aplicación de esa audiencia. El issuer exige HTTPS, con excepción de HTTP en loopback para desarrollo. El secreto se conserva exactamente, incluidos sus espacios. Los timeouts siempre son finitos; no se convierte una duración positiva inferior a un milisegundo en un timeout infinito.

## Políticas en ejecución

Para recoger cambios de política sin reiniciar, pasar el cliente, dentro de la configuración de autorización del resource server:

```java
http.authorizeHttpRequests(authz -> {
    authz.requestMatchers("/health").permitAll();
    DynamicAuthConfigurer.applyRules(authz, endpointPolicyClient);
});
```

Este overload consulta un snapshot inmutable que se actualiza al vencer el TTL. Los recursos no cubiertos por una regla se deniegan. Los grants se eliminan ante una respuesta vacía; un fallo no mantiene permisos más allá del TTL del último resultado válido. Las peticiones concurrentes no ejecutan refrescos simultáneos. El fallo de una consulta expirada se cachea como denegación para evitar una llamada a la red por cada petición.

El overload anterior `applyRules(authz, List<SecurityRuleDto>)` conserva una lista estática de políticas y requiere reconstruir la configuración para recoger modificaciones. Declarar las rutas públicas antes de aplicar las políticas; el helper añade una denegación para cualquier ruta restante.

Una policy con authorities vacías deniega; no equivale a acceso público. Métodos desconocidos, patterns inválidos y authorities nulas o vacías no generan grants. El servidor devuelve rutas específicas antes que patrones amplios; un productor alternativo debe mantener el orden de precedencia que desee aplicar.

`fail-closed=false` puede producir una lista vacía desde el cliente para compatibilidad, pero el configurador deniega igualmente recursos sin una regla. No proporciona un modo de acceso abierto.

La biblioteca aplica políticas de rutas. Mientras `auth.server.bearer.mode` sea `NONE` (por defecto), el resource server debe configurar su autenticación bearer y verificar su propia audiencia. Los modos `INTROSPECTION` y `JWT`, la separación entre validar el bearer, aplicar políticas y comprobar la propiedad del recurso, y la matriz de compatibilidad están en [docs/INTEGRATION_CONTRACT.md](docs/INTEGRATION_CONTRACT.md). La introspección HTTP de Auth Server solo activa access tokens, para impedir que un refresh token se use como bearer. Los cambios en aplicaciones consumidoras externas no forman parte de esta revisión local.

El cliente HTTP de políticas no sigue redirecciones. Un 3xx sin una política válida produce la misma denegación segura que una respuesta vacía o fallida, sujeto al TTL de la última política válida. Esto mantiene permisos y credenciales Basic en el endpoint configurado. El programa de pruebas ampliado está en `../auth-server/docs/security/SECURITY_PROGRAM.md`.

## Multigrupo

Con un [grupo activo](../../docs/MULTIGRUPO.md), el token validado dice cuál es y trae sus atributos de la aplicación:

```java
VerifiedBearer bearer = validator.validate(token);
String pool = bearer.activeGroupDetails()
    .map(g -> (String) g.attributes().get("pool"))
    .orElseThrow(() -> new AccessDeniedException("Sin grupo activo"));
```

Elige siempre el pool desde el token validado, nunca desde un parámetro del navegador.

## Administración por máquina

`MachineAdminClient` llama a la [API de administración por máquina](../../docs/ADMINISTRACION_POR_MAQUINAS.md) de una aplicación con un cliente confidencial con `client_credentials` y los scopes que necesite (`users.read`, `users.block`, `users.roles`, `users.invite`, `roles.write`, `groups.read`, `groups.members`…). Pide un token por scope, lo reutiliza hasta poco antes de caducar y lanza `AuthServerApiException` con el código estable (`role_in_use`, `too_many_requests`…) y `Retry-After`.

```java
var admin = new MachineAdminClient(restTemplate, issuer, clientId, clientSecret, "MI_APP");
admin.syncRoles(List.of(new MachineAdminClient.Role("socio", "Socio de la tienda")), false);
var page = admin.listUsers("ana", 50, 0);   // page.total() = X-Total-Count
admin.block(page.items().getFirst().userId());
for (var group : admin.listGroups()) { /* un pool por grupo (multigrupo) */ }
admin.addRedirect("cliente-web", "https://entradas.club.example/callback", false); // P2.31
```

El cliente de máquina no debe tener «Exigir DPoP» si usa este ayudante (no firma pruebas). Una instancia por aplicación; es segura entre hilos.

## Perfil de la persona desde la aplicación

`AccountApiClient` sirve al backend confidencial que muestra «Mi perfil» ([guía](../../docs/PERFIL_DESDE_LA_APLICACION.md)):

```java
var account = new AccountApiClient(restTemplate, issuer, clientId, clientSecret, "MI_APP");
String token = account.exchange(personAccessToken, "account email");
var profile = account.profile(token);
account.updateProfile(token, new AccountApiClient.ProfileUpdate("Ana Pérez", null, null, "es", null));
URI cambiarMfa = account.actionUrl("mfa", "https://mi-app.example/perfil");  // página de Auth Server con vuelta
```

El token de cuenta vale lo que le quede al de la persona; el ayudante no lo guarda. Contraseña, correo, MFA y passkeys solo se cambian en las páginas de Auth Server (`actionUrl`).

## Publicación

Coordenadas en Maven Central: `es.construk.security:auth-rs-lib`. La versión está en `<revision>` de `pom.xml` (`X.Y.Z-SNAPSHOT` mientras se desarrolla).

Se publica desde el monorepo `construk/auth-server` con etiquetas `sdk-vX.Y.Z`:

1. Un PR fija `<revision>X.Y.Z</revision>` y añade la sección `## X.Y.Z — AAAA-MM-DD` en `CHANGELOG.md`.
2. Tras fusionarlo y pasar Verify en `main`, se lanza a mano *Publish SDK to Maven Central* (`.github/workflows/sdk-release.yml`) con la versión; firma, publica, crea `sdk-vX.Y.Z` y adjunta los artefactos.
3. Después se vuelve a `X.Y.(Z+1)-SNAPSHOT`.

Requiere el environment `maven-central` con los secretos `CENTRAL_USERNAME`, `CENTRAL_PASSWORD`, `GPG_PRIVATE_KEY` y `GPG_PASSPHRASE`. Detalle en [docs/RELEASES.md](../../docs/RELEASES.md).
