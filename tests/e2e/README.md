# Pruebas de navegador de la plataforma

Las pruebas de navegador de `auth-server`, `portal-admin` y `auth-e2e` se ejecutan
desde este workspace Playwright. El lockfile y la versión de Chromium son compartidos;
los resultados actuales quedan bajo `.tmp/e2e/` y no modifican los informes históricos.

## Proyectos Playwright

| Proyecto             | Evidencia                                                                        | Servicios                                           |
| -------------------- | -------------------------------------------------------------------------------- | --------------------------------------------------- |
| `ui-mock`            | Estados visuales, errores y comportamiento del portal con respuestas controladas | Emisor OIDC simulado y Angular compilado            |
| `portal-development` | Portal mediante Angular CLI y su proxy, contra el fixture HTTP real              | Servidor Java de pruebas y `ng serve`               |
| `browser-fixture`    | Flujos de autenticación y recuperación del servidor empaquetado                  | Servidor Java de pruebas con H2 efímera             |
| `platform-opaque`    | API, OIDC y portal contra imágenes candidatas con access tokens opacos           | Stack Docker construido desde el checkout           |
| `platform-jwt`       | Los mismos contratos de plataforma con JWT                                       | Stack Docker construido desde el checkout           |
| `platform-tls`       | Sesiones compartidas, pérdida de nodo y recuperación de PostgreSQL               | Suite especializada de clúster y gateway TLS        |
| `passkeys`           | Registro, autenticación, recuperación y retirada con autenticadores virtuales    | Servidor Java HTTPS y Chromium con WebAuthn virtual |

Los perfiles `ui-mock` y `portal-development` solo validan sus superficies indicadas;
no cuentan como prueba de integración del stack completo. Los perfiles de plataforma
usan servicios reales y el consumidor independiente conserva su proceso y validación.
Las suites oficial OIDC e interoperabilidad conservan sus lanzadores especializados.

## Ejecución

Requiere Node 24.21.0, npm 11.19.0 y Chromium. El servidor fixture requiere JDK 25;
los proyectos de plataforma y clúster requieren JDK 25 y Docker Compose v2.

```powershell
npm ci --ignore-scripts
npm exec --workspace @construk/auth-e2e -- playwright install chromium
npm run e2e:ui
npm run e2e:dev
npm run e2e
```

`npm run e2e:ui` ejecuta únicamente `ui-mock`. `npm run e2e:dev` valida el proxy
de desarrollo. `npm run e2e` construye SDK, servidor, portal y consumidor desde el
checkout, levanta el stack aislado y ejecuta `platform-opaque`. Para JWT, usar
`$env:AUTH_TOKEN_FORMAT='JWT'; npm run e2e` en PowerShell o
`AUTH_TOKEN_FORMAT=JWT npm run e2e` en Bash.

Los recorridos del fixture Java y las passkeys se coordinan mediante
`scripts/verify_browser.ps1` o `scripts/verify_browser.sh`; el clúster se ejecuta
con `scripts/verify_cluster.sh`. Se pueden listar los casos por proyecto sin iniciar
servicios, por ejemplo:

```powershell
npm run --workspace @construk/auth-e2e test -- --list --project=browser-fixture
```

Cada ejecución usa su proyecto Playwright, sus datos y sus informes. Los reportes JSON,
JUnit, HTML, trazas y capturas van a `.tmp/e2e/`; los artefactos específicos del fixture
que consumen las pruebas permanecen en `apps/auth-server/target/e2e/`. Un fallo en una
prueba de integración no se sustituye por datos de respuesta simulados.
