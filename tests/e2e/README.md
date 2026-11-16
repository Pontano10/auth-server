# Pruebas de navegador de la plataforma

Las pruebas de navegador de `auth-server` y `portal-admin` (y la suite de plataforma antes
llamada auth-e2e, hoy integrada aquí) se ejecutan desde este workspace Playwright. El lockfile y la versión de Chromium son compartidos;
los resultados actuales quedan bajo `.tmp/e2e/` y no modifican los informes históricos.

## Proyectos Playwright

| Proyecto             | Evidencia                                                                        | Servicios                                                          |
| -------------------- | -------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| `ui-mock`            | Estados visuales, errores y comportamiento del portal con respuestas controladas | Emisor OIDC simulado y Angular compilado                           |
| `portal-development` | Portal mediante Angular CLI y su proxy, contra el fixture HTTP real              | Servidor Java de pruebas y `ng serve`                              |
| `browser-fixture`    | Flujos de autenticación y recuperación del servidor empaquetado                  | Servidor Java de pruebas con H2 efímera                            |
| `platform-opaque`    | API, OIDC y portal contra imágenes candidatas con access tokens opacos           | Stack Docker construido desde el checkout                          |
| `platform-jwt`       | Los mismos contratos de plataforma con JWT                                       | Stack Docker construido desde el checkout                          |
| `email-smtp`         | Verificación, MFA, recuperación y reintento del outbox con mensajes recibidos    | Imágenes candidatas, base de datos de prueba y Mailpit con STARTTLS autenticado |
| `platform-tls`       | Sesiones compartidas, pérdida de nodo y recuperación de PostgreSQL               | Suite especializada de clúster y gateway TLS                       |
| `passkeys`           | Registro, autenticación, recuperación y retirada con autenticadores virtuales    | Servidor Java HTTPS y Chromium con WebAuthn virtual                |

Los perfiles `ui-mock` y `portal-development` solo validan sus superficies indicadas;
no cuentan como prueba de integración del stack completo. Los perfiles de plataforma
usan servicios reales y el consumidor independiente conserva su proceso y validación.
Las suites oficial OIDC e interoperabilidad conservan sus lanzadores especializados.
`email-smtp` consulta la API autenticada de Mailpit desde el ejecutor local; el buzón solo
se publica en loopback y acepta destinatarios `example.test`. El código de verificación,
el MFA y las credenciales de recuperación se leen del mensaje entregado, nunca de la base
de datos. Sus trazas y capturas de pantalla están desactivadas para no guardar esos secretos.

## Formularios alojados y cabeceras del navegador

Las pruebas Java (MockMvc) llaman al servidor sin navegador: no envían `Origin`, `Referer` ni
cookies como lo hace uno real, así que no pueden ver un fallo que nace de cómo el navegador
construye la petición (por ejemplo, una página con `<meta name="referrer" content="no-referrer">`
hace que su formulario llegue con `Origin: null` y el filtro CORS lo rechace). Dos specs lo cubren:

- `email-smtp/hosted-forms.spec.ts` abre cada página alojada sin sesión y envía sus formularios
  POST como lo haría el navegador sin script; falla si la respuesta es el rechazo del filtro CORS
  o si la petición salió con `Origin: null`. Una página nueva con formulario se añade a su lista.
- `email-smtp/invitation.spec.ts` recorre una invitación entera desde el portal hasta la cuenta
  creada, leyendo el enlace del correo entregado por SMTP y corrigiendo en la página un usuario
  y una contraseña rechazados.

Regla para pantallas nuevas: todo recorrido que una persona hace con un enlace de correo o un
formulario alojado necesita una prueba que lo haga **en el navegador**, sin llamar a la API por
detrás.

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
checkout, levanta el stack aislado y ejecuta `platform-opaque` y `email-smtp`. Para
ejecutar solo el recorrido de correo, usar `npm run e2e -- --project=email-smtp`. Para JWT, usar
`$env:AUTH_TOKEN_FORMAT='JWT'; npm run e2e` en PowerShell o
`AUTH_TOKEN_FORMAT=JWT npm run e2e` en Bash.

El stack E2E requiere OpenSSL 1.1.1 o superior para emitir una CA y un certificado efímeros
con `DNS:mailpit`. El ejecutor instala esa CA en un truststore PKCS12 usado por JDK 25; la
validación de nombre del certificado permanece activa. SMTP y su API usan credenciales
aleatorias por ejecución, guardadas en `.tmp/monorepo/runs/<id>/work` y eliminadas al cerrar
el entorno. Mailpit no publica SMTP ni tiene relay externo.

Los recorridos del fixture Java y las passkeys se coordinan mediante
`scripts/verify_browser.ps1` o `scripts/verify_browser.sh`; el clúster se ejecuta
con `scripts/verify_cluster.sh`. Se pueden listar los casos por proyecto sin iniciar
servicios, por ejemplo:

```powershell
npm run --workspace @construk/auth-e2e test -- --list --project=browser-fixture
```

En CI, Verify reparte estos proyectos en jobs paralelos: `browser-flows` (fixture y plataforma),
`browser-passkeys`, `browser-cluster` (`platform-tls`, runner `auth-server-cluster`) y `browser-mail`
(`email-smtp`); el job `browser` los agrupa.

Cada ejecución usa su proyecto Playwright, sus datos y sus informes. Los reportes JSON,
JUnit, HTML, trazas y capturas van a `.tmp/e2e/`; los artefactos específicos del fixture
que consumen las pruebas permanecen en `apps/auth-server/target/e2e/`. Un fallo en una
prueba de integración no se sustituye por datos de respuesta simulados.
