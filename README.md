<p align="center">
  <img src="docs/img/logotipo-900.png" width="320" alt="construk">
</p>

# Auth Server platform

The repository is the shared source for the OAuth/OIDC server, Angular administration portal,
resource-server SDK, consumers and end-to-end suites. Component ownership is visible in the
repository map:

| Component | Path |
| --- | --- |
| OAuth/OIDC server, BFF and authentication pages | `apps/auth-server/` |
| Angular administration portal | `apps/portal-admin/` |
| Java resource-server library | `libs/auth-rs-lib/` |
| Java 8 resource-server library (Spring 5, `javax.servlet`) | `libs/auth-rs-lib-java8/` |
| Browser tests | `tests/e2e/` |
| Independent test consumers | `test-apps/` |
| Test and deployment configurations | `deploy/` |

The root Maven POM aggregates server and SDK without changing their component parents or published
coordinates. The portal and cross-component browser suite are npm workspaces with a single root
lockfile; the server's browser fixture retains its own lockfile.

## Desarrollo y verificación

Usa Node 24.21.0, npm 11.19.0, JDK 25 para el servidor, JDK 21 para SDK/consumidor y Docker Compose
v2 para los entornos integrados. En Windows, se puede activar el runtime Node verificado desde
PowerShell con `. .\apps\portal-admin\scripts\use-node.ps1`.

```powershell
npm ci
npm run doctor
npm run version:check
npm run build
npm run verify:fast
npm run e2e:ui
npm run e2e
```

`npm run dev` crea un stack con datos sintéticos y devuelve su ID; `npm run dev:down -- --run-id <id>`
detiene solo ese entorno. Los envoltorios `scripts/monorepo.ps1` y `scripts/monorepo.sh` permiten
invocar los comandos desde cualquier directorio. `npm run verify` coordina las suites completas;
consulta `npm run doctor` para dependencias.

## Qué incluye

Servidor OAuth 2.0 / OpenID Connect con Authorization Code + PKCE, MFA, consentimiento, access tokens opacos o JWT y administración de aplicaciones, usuarios y políticas:

- Sesiones OP y concesiones persistidas, revocación unificada y [Back-Channel Logout](docs/BACKCHANNEL_LOGOUT.md).
- [Verificación de correo](docs/EMAIL_VERIFICATION.md), [recuperación de contraseña](docs/PASSWORD_RECOVERY.md) y [de factores](docs/FACTOR_RECOVERY.md), con [notificaciones seguras](docs/IDENTITY_NOTIFICATIONS.md).
- [Passkeys (WebAuthn)](docs/WEBAUTHN.md) y reautenticación para operaciones privilegiadas.
- Portal de administración con BFF, `client_credentials`, `private_key_jwt`, PAR, subjects pairwise, Resource Indicators y algoritmo/claims por cliente ([configuración OIDC](docs/OIDC_CONFIGURATION.md)).
- Perfil probado con la [suite oficial de OpenID](docs/OIDC_CONFORMANCE.md) (sin certificación oficial) y SDK para resource servers.

## Documentación

- **[Hoja de ruta](docs/HOJA_DE_RUTA.md)**: qué falta y en qué orden; es el punto de reanudación vigente.
- **[Índice de documentación](docs/README.md)**: guías de funcionalidad, operación, seguridad y ADR.
- **[Histórico](docs/history/README.md)**: informes de avance, revisiones y análisis fechados.
- [Seguridad](docs/security/SECURITY_PROGRAM.md): programa ASVS 5.0.0 y [dossier de aceptación](docs/security/ACCEPTANCE_DOSSIER_2026-10-22.md); el objetivo vigente es ASVS L2.

## Requisitos

- JDK 25 LTS con un parche de seguridad vigente. El servidor exige exactamente Java 25.x y compila para Java 25.
- Maven Wrapper incluido: Maven 3.10.0, distribución verificada mediante checksum.
- PostgreSQL. La integración se verifica con PostgreSQL 18.6, la versión desplegada junto a ConsBonela Gestión. `username` y `email` comparan sin distinguir mayúsculas ni acentos (collation ICU `ci` de `apps/auth-server/db/schema.sql`); el resto de columnas compara de forma exacta.
- SMTP con STARTTLS obligatorio y verificación del certificado.
- Python 3.11+ para el análisis de dependencias. Docker para las pruebas aisladas de PostgreSQL y Gitleaks.

Las dependencias de esta versión se resuelven desde Maven Central, incluido `sendmail-spring-boot4-starter` (versión en `sendmail.version` de `apps/auth-server/pom.xml`). No se requiere CodeArtifact para compilarla.

## Configuración

Los valores de `.env.example` (en la raíz del repositorio) deben exportarse al entorno del proceso. Spring Boot **no carga automáticamente archivos `.env`**. La aplicación exige credenciales de base de datos y correo, `AUTH_AUDIT_PEPPER` de al menos 32 caracteres y `AUTH_KEY_ENCRYPTION_KEY` con 32 bytes aleatorios codificados en Base64. Estos dos secretos deben ser diferentes y mantenerse fuera de la base de datos y del repositorio.

No hay perfil local activado por defecto. En producción se usan cookies `Secure`, `HttpOnly` y `SameSite=Lax`. El perfil `local` permite HTTP en loopback y mantiene `HttpOnly`.

```powershell
# Después de exportar las variables indicadas en .env.example:
.\mvnw.cmd -f apps/auth-server/pom.xml -B -ntp verify
.\mvnw.cmd -f apps/auth-server/pom.xml spring-boot:run '-Dspring-boot.run.profiles=local'
```

La URL local es `http://localhost:8080/auth-server`. El issuer debe coincidir con la URL pública real, sin barra final. Los orígenes CORS son explícitos y no incluyen rutas. Las páginas de autenticación usan rutas relativas al contexto. Para cambiar el prefijo, ajustar `server.servlet.context-path`, el issuer público, las URIs registradas y el `base-href` del portal; no hace falta editar login/password/MFA/consentimiento.

## Base de datos

Para una instalación nueva, [apps/auth-server/db/schema.sql](apps/auth-server/db/schema.sql) contiene el esquema, sin usuarios, tokens, contraseñas ni claves privadas. Incluye únicamente la fila técnica que serializa las operaciones sobre claves de firma. La configuración inicial de aplicaciones, roles, clientes y administrador debe realizarse como operación de bootstrap de confianza; no existe un alta pública de superadministradores.

El proyecto está en preproducción. En una instalación nueva, usar el esquema final en una base vacía; en las actualizaciones, aplicar una sola vez las migraciones `apps/auth-server/db/20*.sql` antes de reconciliar `schema.sql` (el script VPS sigue ese orden). No se soporta la lectura de credenciales antiguas en texto plano. Los SQL de auditorías anteriores que no coinciden con `20*.sql` se conservan como evidencia histórica. Hibernate valida el esquema y no lo modifica.

`db/script.sql` es un volcado local anterior con datos privados y está excluido de Git. No se debe emplear como fixture público ni incorporarlo al artefacto.

## Verificación

```bash
# Suite normal:
./mvnw -f apps/auth-server/pom.xml -B -ntp clean verify

# Cobertura, análisis estático, PostgreSQL y E2E en Chromium:
scripts/verify.sh --database --browser

# Solo navegador (requiere JDK 25 y Node.js >=20); --passkeys ejecuta la batería WebAuthn
# y --prepare solo compila el classpath de test y Playwright (lo necesita verify_cluster.sh):
scripts/verify_browser.sh

# Suite completa, con PostgreSQL, navegador, dependencias, secretos y biblioteca asociada:
scripts/verify.sh --database --browser --dependencies --secrets --library

# Incluye portal, biblioteca y los navegadores del servidor y del portal real:
scripts/verify_security.sh --database --secrets --frontend --browser

# Recolector actual; el log permite extraer el número de tests Angular ejecutados:
python3 -m unittest discover -s scripts/tests
python3 scripts/collect_security_evidence.py --portal-test-log ruta/al/log-del-runner.log
```

En Windows, `scripts/*.ps1` ejecutan los mismos pasos (`verify.ps1 -PostgreSql -Browser`,
`verify_security.ps1 -PostgreSql -Secrets -Frontend -Browser -NodeDirectory ...`). CI ejecuta los
scripts de Linux.

`verify_postgresql.sh` (o `.ps1`) crea un contenedor con nombre aleatorio, puerto local y credenciales efímeras, carga exclusivamente `apps/auth-server/db/schema.sql` con una cuenta propietaria que no es superusuario, valida los mappings y elimina ese contenedor al terminar. Los resultados de esa ejecución quedan en `apps/auth-server/target/postgresql-reports/`. No conecta a la base de datos de la aplicación.

`verify_security.sh --browser` añade Chromium del servidor y, con `--frontend`, el portal contra auth-server real con H2 efímera. El runner ejecuta los builds Maven en secuencia, conserva el entorno del llamador y registra cada control en `apps/auth-server/target/security/checks.json`. Requiere Docker, JDK 21 y, para el portal, Node >=24.21.0 <25 con npm >=11.19.0 <12. Su ejecución local no demuestra ejecución de una pipeline remota.

Los recursos administrativos `/admin/user/{userId}/sessions` y `/op-sessions` devuelven páginas `{items,total,page,size}` de accesos autorizados y navegadores OP. El acceso conserva su ID de familia al renovar y sigue visible mientras pueda usarse o renovarse. Se puede revocar la familia, cerrar un navegador con todos sus accesos asociados o cerrar todas las sesiones del usuario. El [contrato de sesiones y portal](docs/adr/0005-api-sesiones-y-portal.md) documenta campos, permisos y límites de estas APIs propias.

JaCoCo mide todo el código Java de producción compilado, sin exclusiones adicionales: `verify` exige **95% de líneas y 90% de ramas** (el nivel real el 16/11/2026 es 95,6 % y 90,4 %; el umbral se sube cuando sube la cobertura, nunca se baja). El informe navegable queda en `apps/auth-server/target/site/jacoco/index.html` y el XML en `apps/auth-server/target/site/jacoco/jacoco.xml`. Usar `clean verify` evita acumular cobertura de ejecuciones anteriores. El porcentaje de ramas mide decisiones ejecutadas; las comprobaciones de comportamiento validan además sus resultados.

La suite Java incluye pruebas unitarias, integración HTTP/persistencia con H2, aislamiento por usuario/aplicación, CSRF, credenciales, expiración, revocación, PKCE, MFA y rotación de claves. Las suites de seguridad, administración, cumplimiento OIDC y regresiones se verifican con PostgreSQL real mediante `-PostgreSql`. Las pruebas concurrentes verifican que un código de autorización y un reto MFA solo tengan un ganador, que la activación deje una sola clave activa y que los intentos de contraseña no se pierdan.

Los E2E de navegador se coordinan desde `tests/e2e/` con una instalación Playwright compartida. El perfil `browser-fixture` usa el servidor real en un puerto de loopback y una base H2 efímera; cubre páginas de autenticación, MFA con coordenadas, contraseña temporal, consentimiento, logout, CSRF, cookies, aislamiento y canje simultáneo. `BrowserE2eServer` está en el classpath de test y no se distribuye en el JAR; este fixture conserva el adaptador de correo determinista. Las suites `platform-opaque`, `platform-jwt`, `platform-tls` y `passkeys` mantienen sus integraciones reales. Informes, trazas y capturas actuales se escriben bajo `.tmp/e2e/`; los artefactos auxiliares del servidor permanecen en `apps/auth-server/target/e2e/`. Consulta [`tests/e2e/README.md`](tests/e2e/README.md) para comandos y límites de cada perfil.

El perfil `security-audit` genera el SBOM CycloneDX en `apps/auth-server/target/sbom/bom.json` y `bom.xml`. SpotBugs + FindSecBugs escriben `apps/auth-server/target/spotbugsXml.xml`; `check_static_analysis.py` rechaza avisos de prioridad alta no revisados y análisis incompletos. Las excepciones CSRF están acotadas y justificadas en `apps/auth-server/config/spotbugs-exclude.xml`.

El análisis OSV consulta coordenadas públicas resueltas, incluidos los componentes públicos de SendMail. Los grupos privados se excluyen salvo autorización explícita mediante `--include-owned-public-group`. Un fallo de red o una respuesta incompleta produce un error de verificación. Un resultado sin coincidencias describe la consulta de ese momento; no certifica ausencia de vulnerabilidades.

La biblioteca de resource servers se encuentra en `libs/auth-rs-lib/` y conserva sus coordenadas Maven, pruebas y README. Para políticas que deban actualizarse en ejecución se debe usar su nuevo overload de `DynamicAuthConfigurer.applyRules(authz, endpointPolicyClient)`.

## Integración continua

Todo el CI vive en `.github/workflows` y corre en runners propios (`self-hosted`); no se usan runners de GitHub ni se publica ninguna imagen en registros.

| Workflow | Cuándo | Qué hace |
| --- | --- | --- |
| `verify.yml` (Verify) | Cada PR y cada noche en `main` (no se repite al fusionar). Cada PR ejecuta solo los jobs que necesitan sus ficheros (`scripts/ci_scope.py`): documentación, ninguno; portal, sin las suites Java; SDK, sin las del servidor; una ruta que el script no conoce, todos. Los que no hacen falta salen como omitidos y los checks obligatorios pasan. | Jobs en dos pistas paralelas (`verify` → `postgresql` → `browser-flows`, y `security` → SDK → `consumer` → `portal` → `browser-mail` → `browser-passkeys`; `browser-cluster` en su propio pool): `verify` (tests, cobertura 95 % de líneas y 90 % de ramas, SpotBugs), `sdk`, `sdk-java8` (JDK 8 y 25 más auditoría OSV), `consumer`, `portal`, `postgresql`, `browser-flows`, `browser-passkeys`, `browser-cluster`, `browser-mail`, `security` (gitleaks sobre código e historial, OSV, SBOM). El job `browser` agrupa los cuatro `browser-*` y es el check obligatorio. |
| `release-draft.yml` | Push a `main` | Deja un borrador de release si el pom tiene versión `X.Y.Z`. |
| `image.yml` (Image) | PR que cambia algo de la imagen (Dockerfile, pom, package, deploy) y al publicar una release | Construye las imágenes para comprobar que compilan; en una release exige que el tag coincida con el pom. No publica nada. |
| `conformance.yml` (Conformance) | Semanal (lunes) y cambios en OIDC | Suite oficial OpenID e interoperabilidad. |
| `sdk-release.yml` (Publish SDK) | Manual | Firma y publica `auth-rs-lib` en Maven Central. |
| `dependabot-auto-merge.yml` | PR de Dependabot | Fusiona solos los parches y menores cuando pasa el CI; los mayores se revisan a mano. |

Etiquetas de runner: `auth-server-standard` para todos los jobs y `auth-server-cluster` (más memoria) solo para `browser-cluster`; hay que declararlas en `.github/actionlint.yaml`. Los checks obligatorios de `main` son `verify`, `browser`, `security`, `postgresql` e `image`. Dependabot agrupa Maven, Docker, GitHub Actions, Angular y lint en un PR mensual por grupo.

## API principal

Todos los endpoints usan el prefijo `/auth-server`.

| Endpoint | Uso |
| --- | --- |
| `GET /.well-known/openid-configuration` | Descubrimiento OIDC |
| `GET /authorize`, `POST /authorize` | Authorization Code, scopes permitidos, PKCE S256, MFA y consentimiento |
| `POST /token` | Canje de código o rotación de refresh token |
| `GET /userinfo`, `POST /userinfo` | Claims mediante access token con scope `openid` |
| `GET /jwks` | Claves públicas publicadas |
| `POST /introspect` | Introspección de access tokens para clientes confidenciales autorizados |
| `POST /revoke` | Revocación con autenticación de cliente |
| `GET /logout`, `POST /logout` | Confirmación de cierre y cierre con CSRF, respectivamente |
| `POST /session/logout` | Cierre de sesión web con CSRF, sin redirect a cliente |
| `/mfa/**`, `/consent/**`, `/password/change` | Operaciones de sesión protegidas con CSRF |
| `/admin/**` | API administrativa con bearer de audiencia `GLOBAL_ADMIN` por defecto |
| `/audiences/{aud}/endpoint-policies` | Políticas de una aplicación, con credenciales de cliente de esa aplicación |
| `/provision/apps/{appCode}/**` | Provisión autorizada y limitada a la aplicación correspondiente |

Los endpoints OAuth aceptan `client_secret_basic` o `client_secret_post` para clientes confidenciales. Los clientes públicos no envían secreto y requieren PKCE. La introspección HTTP no activa refresh tokens; estos se canjean únicamente en `/token`.

Cada cliente puede tener varias audiencias permitidas. La autorización selecciona un único recurso mediante `resource`; si hay varias audiencias y no se selecciona ninguna, el canje falla con `invalid_target`. La rotación de refresh tokens conserva la caducidad absoluta de la concesión; reutilizar uno ya rotado revoca su familia de tokens.

## Operación

Cada versión publicada queda marcada con el tag `vX.Y.Z`; no se publican imágenes en ningún registro y las de una versión se construyen desde su tag. El procedimiento está en [RELEASES.md](docs/RELEASES.md) y los cambios en [CHANGELOG.md](CHANGELOG.md). Los scripts de comprobación no despliegan ni publican.

En la configuración predeterminada, PostgreSQL comparte las sesiones, los límites por IP/cliente y las transacciones BFF entre instancias; el perfil local mantiene esos límites y sesiones en memoria por instancia. La alta disponibilidad sigue pendiente de validación en un despliegue multiinstancia. Los headers reenviados se ignoran por defecto; para aceptar los del proxy, configura `AUTH_TRUSTED_PROXIES` con las direcciones de los proxies propios. Ver [OPERATIONS.md](docs/OPERATIONS.md) para secretos, cifrado de claves existentes, rollback y comprobaciones posteriores al despliegue.
