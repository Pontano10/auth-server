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
consulta `npm run doctor` para dependencias y `docs/plan/monorepo-backlog.json` para el alcance
actual de cada fase.

El [avance MFA-02](docs/history/PLAN_ACCION_AVANCE_MFA02_2026-10-18.md) integra [passkeys/WebAuthn](docs/WEBAUTHN.md): alta, MFA, gestión, evidencia SSO y recuperación limitada con UV, revocación y respaldos de un uso. Permanece desactivado por defecto y requiere RP ID/orígenes HTTPS explícitos. Conserva el perfil OIDC y los access tokens OPAQUE/JWT; el siguiente incremento es el step-up por acción de MFA-03.

El [avance REC-05](docs/history/PLAN_ACCION_AVANCE_REC05_2026-10-16.md) completa la [UX y aceptación de recuperación](docs/RECOVERY_UX.md): errores accesibles, recencia explícita, tratamiento de respuestas perdidas, limpieza de secretos y pruebas con contexto/marca personalizados.

Servidor OAuth 2.0 / OpenID Connect con Authorization Code + PKCE, MFA, consentimiento, access tokens opacos o JWT y administración de aplicaciones, usuarios y políticas.

El [avance REC-04](docs/history/PLAN_ACCION_AVANCE_REC04_2026-10-16.md) incorpora [recuperación de factores](docs/FACTOR_RECOVERY.md): respaldos de un uso, reposición con MFA reciente y doble aprobación administrativa para tarjeta o correo. Las rutas antiguas de edición y alta no sustituyen ese procedimiento.

El [avance REC-03](docs/history/PLAN_ACCION_AVANCE_REC03_2026-10-16.md) incorpora [recuperación segura de contraseña](docs/PASSWORD_RECOVERY.md): respuesta pública genérica, intención y correo cifrados, prueba de un uso, límites configurables y revocación global con MFA conservado. Corrige además la lectura de retos concurrentes y el historial deshabilitado.

El [avance REC-02](docs/history/PLAN_ACCION_AVANCE_REC02_2026-10-16.md) incorpora [verificación del correo actual](docs/EMAIL_VERIFICATION.md), límites persistentes, reautenticación y cambio de dirección con revocación común desde portal-admin. `email_verified` refleja una prueba consumida para la versión vigente, con OPAQUE y JWT.

La [configuración OIDC](docs/OIDC_CONFIGURATION.md) describe las correcciones de interoperabilidad, el formato de access token por cliente/aplicación y el flujo de autenticación mediante transacciones explícitas.

La [revisión final y correcciones del 8 de octubre](docs/history/OIDC_HARDENING_2026-10-08.md) compara el perfil implementado con el estándar y conserva la validación de esa fecha con `portal-admin`. La [revisión ampliada anterior](docs/history/OIDC_DEEP_REVIEW_2026-10-08.md) conserva la reproducción inicial de los seis hallazgos ya corregidos. La [revisión tras las correcciones anteriores](docs/history/OIDC_REVIEW_2026-10-08_UPDATED.md) conserva la evidencia de esa ejecución.

La [hoja de ruta vigente](docs/HOJA_DE_RUTA.md) (26-10-2026) dice qué falta y en qué orden. El [plan de acción del 15 de octubre](docs/PLAN_ACCION_IDENTIDAD_2026-10-15.md) organiza la implementación de sesiones, recuperación, conformidad, passkeys, BFF, integración de APIs y operación. Su [primer avance](docs/history/PLAN_ACCION_AVANCE_2026-10-15.md) corrige el listado y la revocación de concesiones renovables. El [backlog estructurado](docs/plan/identity-action-backlog-2026-10-15.json) distingue tareas completadas, parciales y pendientes.

El [avance OID-01](docs/history/PLAN_ACCION_AVANCE_OID01_2026-10-15.md) prepara los perfiles oficiales Basic OP y Config OP con un catálogo versionado, fuentes fijadas y laboratorio HTTPS aislado. La [guía de conformidad](docs/OIDC_CONFORMANCE.md) permite reproducir su preparación y la posterior ejecución local de la suite oficial.

El [avance OID-02](docs/history/PLAN_ACCION_AVANCE_OID02_2026-10-15.md) valida login, renovación, UserInfo, rotación JWKS y logout con un RP servidor Authlib y una API oauth4webapi, en procesos separados del OP. Sus 62 escenarios OPAQUE/JWT se integran en `verify_security.sh --browser` (o `verify_security.ps1 -Browser`); no equivalen a certificación oficial.

El [avance OID-03](docs/history/PLAN_ACCION_AVANCE_OID03_2026-10-16.md) corrige la revocación de tokens derivados de un código reutilizado y ejecuta la suite oficial local con OPAQUE y JWT: 72 módulos, sin fallos, conservando avisos, omisiones y revisiones visuales. El [análisis OIDC actualizado](docs/history/OIDC_ANALISIS_2026-10-16.md) compara coincidencias, diferencias y ampliaciones; esta evidencia no constituye certificación OpenID.

El [segundo avance, SES-02](docs/history/PLAN_ACCION_AVANCE_SES02_2026-10-15.md) separa la sesión OP, el binding de cliente, la concesión y la familia de credenciales. El [ADR 0002](docs/adr/0002-persistencia-sesiones-concesiones.md) documenta el esquema nuevo, los bloqueos y los límites. `OIDC_OP_SESSION_MAX_LIFETIME_SECONDS` configura la vida absoluta de la sesión OP; por defecto son 12 horas, acotadas además por la inactividad de HttpSession.

El [avance BAS-04](docs/history/PLAN_ACCION_AVANCE_BAS04_2026-10-15.md) fija el [perfil OIDC y sus políticas](docs/adr/0003-perfil-oidc-politicas-y-limites.md). El JWT de acceso dura como máximo 300 segundos por defecto (`OIDC_JWT_ACCESS_TOKEN_MAX_LIFETIME_SECONDS`, rango 60–3.600); conserva un TTL de cliente más corto. Las extensiones de claims no pueden sobrescribirse entre sí ni fabricar evidencia de autenticación. La revocación inmediata exige validación online en la API consumidora.

El [avance SES-03](docs/history/PLAN_ACCION_AVANCE_SES03_2026-10-15.md) añade épocas de seguridad y recibos de consentimiento, e implementa el núcleo de cierre por OP y global. El [ADR 0004](docs/adr/0004-barreras-revocacion-y-aislamiento.md) define la barrera persistida y el requisito READ_COMMITTED, configurado explícitamente en Hikari. Las nuevas acciones de API y portal se entregan en SES-04.

La revisión del 7 de octubre de 2026 está documentada en [el informe de seguridad y calidad](docs/history/SECURITY_REVIEW_2026-10-07.md). Los cambios de configuración y el procedimiento de actualización están en [la guía de operación](docs/OPERATIONS.md).

El [programa de seguridad](docs/security/SECURITY_PROGRAM.md) y el [dossier de aceptación del 22 de octubre](docs/security/ACCEPTANCE_DOSSIER_2026-10-22.md) cubren `auth-rs-lib` y `portal-admin`, con 345 controles ASVS 5.0.0 y 148 escenarios. El runner `scripts/verify_security.sh` (o `.ps1` en Windows) mantiene visibles los fallos de cobertura y del inventario completo de dependencias; el objetivo ASVS L3 sigue pendiente de verificación.

## Requisitos

- JDK 25 con un parche de seguridad vigente. El proyecto exige Java 25 o superior y compila para Java 25.
- Maven Wrapper incluido: Maven 3.9.16, distribución verificada mediante checksum.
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

El proyecto está en preproducción: usar el esquema final en una base vacía. No se soporta la lectura de credenciales antiguas en texto plano ni se requieren migraciones de datos. Los SQL de auditorías anteriores se conservan como evidencia histórica. Hibernate valida el esquema y no lo modifica.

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

JaCoCo mide todo el código Java de producción compilado, sin exclusiones adicionales: `verify` exige **90% de líneas y 90% de ramas**. El informe navegable queda en `apps/auth-server/target/site/jacoco/index.html` y el XML en `apps/auth-server/target/site/jacoco/jacoco.xml`. Usar `clean verify` evita acumular cobertura de ejecuciones anteriores. El porcentaje de ramas mide decisiones ejecutadas; las comprobaciones de comportamiento validan además sus resultados.

La suite Java incluye pruebas unitarias, integración HTTP/persistencia con H2, aislamiento por usuario/aplicación, CSRF, credenciales, expiración, revocación, PKCE, MFA y rotación de claves. Las suites de seguridad, administración, cumplimiento OIDC y regresiones se verifican con PostgreSQL real mediante `-PostgreSql`. Las pruebas concurrentes verifican que un código de autorización y un reto MFA solo tengan un ganador, que la activación deje una sola clave activa y que los intentos de contraseña no se pierdan.

Los E2E de navegador se coordinan desde `tests/e2e/` con una instalación Playwright compartida. El perfil `browser-fixture` usa el servidor real en un puerto de loopback y una base H2 efímera; cubre páginas de autenticación, MFA con coordenadas, contraseña temporal, consentimiento, logout, CSRF, cookies, aislamiento y canje simultáneo. `BrowserE2eServer` está en el classpath de test y no se distribuye en el JAR; este fixture conserva el adaptador de correo determinista. Las suites `platform-opaque`, `platform-jwt`, `platform-tls` y `passkeys` mantienen sus integraciones reales. Informes, trazas y capturas actuales se escriben bajo `.tmp/e2e/`; los artefactos auxiliares del servidor permanecen en `apps/auth-server/target/e2e/`. Consulta [`tests/e2e/README.md`](tests/e2e/README.md) para comandos y límites de cada perfil.

El perfil `security-audit` genera el SBOM CycloneDX en `apps/auth-server/target/sbom/bom.json` y `bom.xml`. SpotBugs + FindSecBugs escriben `apps/auth-server/target/spotbugsXml.xml`; `check_static_analysis.py` rechaza avisos de prioridad alta no revisados y análisis incompletos. Las excepciones CSRF están acotadas y justificadas en `apps/auth-server/config/spotbugs-exclude.xml`.

El análisis OSV consulta coordenadas públicas resueltas, incluidos los componentes públicos de SendMail. Los grupos privados se excluyen salvo autorización explícita mediante `--include-owned-public-group`. Un fallo de red o una respuesta incompleta produce un error de verificación. Un resultado sin coincidencias describe la consulta de ese momento; no certifica ausencia de vulnerabilidades.

La biblioteca de resource servers se encuentra en `libs/auth-rs-lib/` y conserva sus coordenadas Maven, pruebas y README. Para políticas que deban actualizarse en ejecución se debe usar su nuevo overload de `DynamicAuthConfigurer.applyRules(authz, endpointPolicyClient)`.

## Integración continua

Todo el CI vive en `.github/workflows` y corre en runners propios (`self-hosted`); no se usan runners de GitHub ni se publica ninguna imagen en registros.

| Workflow | Cuándo | Qué hace |
| --- | --- | --- |
| `verify.yml` (Verify) | Cada PR y push a `main` | Jobs en paralelo: `verify` (tests, cobertura 90 %, SpotBugs), `sdk`, `sdk-java8` (JDK 8 y 25 más auditoría OSV), `consumer`, `portal`, `postgresql`, `browser-flows`, `browser-passkeys`, `browser-cluster`, `browser-mail`, `security` (gitleaks sobre código e historial, OSV, SBOM). El job `browser` agrupa los cuatro `browser-*` y es el check obligatorio. En `main`, `release-draft` deja un borrador de release si el pom tiene versión `X.Y.Z`. |
| `image.yml` (Image) | Cada PR y al publicar una release | Construye las imágenes para comprobar que compilan; en una release exige que el tag coincida con el pom. No publica nada. |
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

El límite de intentos por IP protege cada instancia. Un despliegue con varias instancias necesita límites compartidos en el proxy y una estrategia de sesiones. Los headers reenviados se ignoran por defecto; su confianza debe configurarse en la capa de proxy del entorno. Ver [OPERATIONS.md](docs/OPERATIONS.md) para secretos, cifrado de claves existentes, rollback y comprobaciones posteriores al despliegue.
