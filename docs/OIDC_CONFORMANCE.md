# Preparación y ejecución reproducible de la suite OIDC

OID-01 prepara los perfiles **Basic OP** y **Config OP**, conforme a las [instrucciones oficiales para OPs](https://openid.net/certification/connect_op_testing/) y los [perfiles de conformidad](https://openid.net/wordpress-content/uploads/2018/06/OpenID-Connect-Conformance-Profiles.pdf). La decisión, el aislamiento y las capacidades que quedan fuera se describen en el [ADR 0007](adr/0007-preparacion-conformidad-oidc.md).

## Archivos versionados

| Archivo | Función |
| --- | --- |
| `config/oidc/conformance-profile.json` | Planes, variantes, política y 23 grupos que clasifican los 39 módulos declarados. No contiene resultados oficiales. |
| `config/oidc/conformance-suite.lock.json` | Repositorio, revisión, inventario y hashes de 41 fuentes oficiales. |
| `config/oidc/suite-config.template.json` | Configuración importable en la UI tras sustituir sus valores con el generador. Los secretos no se versionan. |
| `scripts/prepare_oidc_conformance.py` | Validación del catálogo/fuentes y generación de certificados, clientes y configuración privada. |
| `scripts/start_oidc_conformance_lab.ps1` | Compilación y ejecución del issuer aislado en primer plano. |
| `scripts/verify_oidc_conformance_lab.py` | Arranque, smoke con Chromium/validador independiente y cierre de la JVM. |
| `scripts/verify_oidc_official.ps1` | Compila y ejecuta la suite oficial fijada con ambos formatos, en servicios efímeros locales. |
| `e2e/conformance/run.mjs` | Conduce el navegador según los métodos/URLs oficiales y captura las pantallas reales requeridas. |
| `scripts/collect_oidc_official.py` | Exige los planes completos y exporta resultados sin credenciales, conservando avisos, omisiones y revisiones. |

## 1. Validar las fuentes de la suite

Desde la raíz de auth-server, con Git, Python 3.11+, JDK 21 y sus herramientas en PATH:

```powershell
# Clonar solo si el directorio no existe; no reutilizar un checkout con cambios.
git clone https://gitlab.com/openid/conformance-suite.git .tmp/oidc-conformance-suite
git -C .tmp/oidc-conformance-suite checkout --detach bc8674283d8f78f5b8e7e5a9348eb4d44e1a49c9
python scripts/prepare_oidc_conformance.py check --source-directory .tmp/oidc-conformance-suite
python -m unittest discover -s scripts/tests
```

`check` sin `--source-directory` valida únicamente el catálogo local; con él verifica además la revisión y los hashes de las fuentes. No ejecuta código de la suite ni pruebas de protocolo. No se cambia automáticamente a una versión nueva. Para actualizar el lock hay que revisar planes, variantes, módulos y requisitos.

## 2. Preparar el issuer y los clientes

```powershell
python scripts/prepare_oidc_conformance.py prepare `
  --output-directory .tmp/oidc-lab-run-01 `
  --suite-base-url https://localhost:8443

# Segundo entorno independiente para probar access tokens JWT:
python scripts/prepare_oidc_conformance.py prepare `
  --output-directory .tmp/oidc-lab-run-02 `
  --suite-base-url https://localhost:8443 `
  --access-token-format JWT
```

Cada directorio debe ser nuevo; el generador no sobrescribe credenciales anteriores. El alias y el puerto del issuer son aleatorios salvo que se pasen `--alias` y `--port`. El callback se deriva como `<suite-base-url>/test/a/<alias>/callback` y se registra exactamente en los cuatro clientes. Los nombres no identifican aplicaciones de producción.

Archivos privados generados:

- `lab.private.json`: credenciales de usuario/clientes, parámetros del laboratorio y contraseñas de cifrado/TLS.
- `suite-config.private.json`: configuración para la suite.
- `*.request.private.json`: manifiestos con nombre del plan, variantes y configuración; no son un cuerpo HTTP directo del API oficial.
- `server.p12`: certificado y clave TLS privados; `server.crt` contiene solo el certificado público.

`preparation.json` es un resumen sin credenciales y declara `official_suite=not_run` y `certification=not_requested`. Los logs del servidor siguen siendo privados: no deben publicarse automáticamente ni adjuntarse a un expediente sin revisión. El certificado caduca a los dos días; después se prepara un directorio nuevo.

## 3. Comprobar el laboratorio

Con Node 24.21.0 y npm 11.19.0 usados por el runner actual, instalar las dependencias E2E según el lock e instalar Chromium si todavía no están disponibles:

```powershell
Push-Location e2e
npm ci --no-audit --no-fund
npx --no-install playwright install chromium
Pop-Location

.\mvnw.cmd -B -ntp test-compile dependency:build-classpath `
  '-Dmdep.includeScope=test' '-Dmdep.outputFile=target/oidc-lab-classpath.txt'
python scripts/verify_oidc_conformance_lab.py --lab-directory .tmp/oidc-lab-run-01
python scripts/verify_oidc_conformance_lab.py --lab-directory .tmp/oidc-lab-run-02
```

`--node C:/ruta/node.exe` permite seleccionar el runtime sin cambiar el PATH. Los smoke se ejecutan secuencialmente porque usan el mismo puerto de callback de ejemplo. Ese puerto debe estar libre; el script falla si otra aplicación lo ocupa. No ejecutar `clean` ni recompilar el mismo `target` mientras está arrancado un laboratorio.

El smoke comprueba HTTPS, Discovery, cuatro recorridos de autorización/consentimiento, firma y claims del ID token con `oauth4webapi`, cookies Secure/HttpOnly, UserInfo GET/POST por cabecera, rechazo del transporte opcional por cuerpo y exigencia de PKCE para el cliente público. Usa confianza TLS explícita y una excepción de SPKI limitada al certificado de prueba en Chromium. No desactiva globalmente la verificación TLS.

El receptor de callback es un servidor HTTPS local de prueba. **No es la suite oficial**. Sus resultados en `smoke-results.json` nunca se contabilizan como resultados de Basic OP o Config OP. El runner elimina resultados anteriores antes de empezar y detiene su propia JVM al terminar, incluso ante fallos.

## 4. Ejecutar automáticamente la suite oficial local

Con el checkout fijado del apartado 1, JDK 21, Python, Docker y el runtime Node seleccionado:

```powershell
.\scripts\verify_oidc_official.ps1 `
  -NodeDirectory 'C:/Dev/Proyectos/Release/auth-server/.tmp/node-runtime/node-v24.21.0-win-x64'
```

El runner construye el JAR de la suite con su comando upstream de construcción sin tests unitarios, verifica que sus fuentes sigan intactas y registra el hash del JAR ejecutado. No desactiva los gates de auth-server. Arranca MongoDB por digest, sin volumen persistente y con bind exclusivo a un puerto aleatorio del loopback. Suite y OP corren en JVM separadas en el host; no se cambia el issuer para resolver conectividad de contenedores.

Se prepara un laboratorio nuevo para OPAQUE y otro para JWT. En cada uno se ejecuta Config OP y después Basic OP, con todos los módulos resueltos por las variantes oficiales. Son **36 módulos aplicables por formato**: 35 Basic y 1 Config. De los 39 declarados, tres se excluyen por la anotación upstream de clientes estáticos: las pruebas específicas de ID token firmado/sin firma y request_uri sin firma. La firma sí se comprueba en el flujo básico. Las omisiones decididas durante la ejecución se conservan como `SKIPPED`.

La suite local usa su modo dev exclusivamente en loopback; no requiere login en Google/GitLab ni envía configuraciones a la Foundation. El navegador conserva cookies dentro del módulo y usa un contexto limpio en el siguiente. El lanzador respeta el límite de login, ejecuta POST como POST y no cambia los parámetros del caso. Las capturas de login se toman antes de rellenar credenciales y los rechazos de redirect se capturan en el OP con HTTP 400. Subirlas a la suite local deja `REVIEW`, pendiente de revisión humana. No se cambia ese resultado por `PASSED`.

Los resultados, logs y capturas originales se guardan en el directorio `.tmp/oidc-official-<formato>-<id>`. Contienen material sensible y no se publican. `target/e2e/oidc-official.json` contiene solo la proyección segura, hashes, resultados y condiciones observadas. El recolector rechaza perfiles parciales, variantes distintas, casos ausentes/duplicados/fallidos, errores del lanzador y revisiones sin evidencia. Una ejecución fallida no conserva un aprobado anterior en ese destino.

`verify_security.ps1 -Browser` incorpora este control como `oidc-official`. Los certificados son efímeros y propios del laboratorio: el resultado no verifica una cadena TLS pública. El runner cierra sus JVM, navegador y contenedor; no modifica almacenes de confianza del sistema.

## 5. Ejecución manual y suite alojada

Arrancar el issuer sin el receptor de smoke:

```powershell
.\scripts\start_oidc_conformance_lab.ps1 -LabDirectory .tmp/oidc-lab-run-01
```

Para ejecutar una instancia propia de la suite, seguir [Build & Run del proyecto oficial](https://gitlab.com/openid/conformance-suite/-/wikis/Developers/Build-%26-Run) usando la revisión fijada. La suite debe alcanzar el issuer y confiar en `server.crt` desde su almacén de confianza dedicado. El laboratorio de loopback funciona con una suite nativa en el mismo host; no debe exponerse cambiando su bind a todas las interfaces. Los contenedores no comparten el loopback del host.

En la UI oficial, crear los dos planes siguientes e importar `suite-config.private.json`:

| Plan | Variantes enviadas al API |
| --- | --- |
| `oidcc-basic-certification-test-plan` | `server_metadata=discovery`, `client_registration=static_client` |
| `oidcc-config-certification-test-plan` | `{}`; discovery y registro estático ya están fijados por el plan |

Basic fija internamente código, modo por defecto y autenticación basic, y cambia a post para su módulo correspondiente. No seleccionar un subconjunto de módulos para declarar aprobado el perfil. No reenviar al API de creación las variantes fijadas por Config: la suite rechaza esa colisión. Los manifiestos generados ya contienen la selección correcta en `variant`; `configuration` es el cuerpo HTTP y los otros campos son parámetros de la petición.

La [suite alojada por la Foundation](https://www.certification.openid.net/) requiere un issuer alcanzable desde su infraestructura. El loopback de esta guía no cumple esa condición. Antes de utilizarla se necesita staging HTTPS accesible, clientes exclusivos para su alias/callback y credenciales distintas de las del laboratorio local. Registrar también la versión real de la suite alojada: no se presume que coincida con el lock de fuentes local. OPS-01 mantiene el despliegue de staging; esta preparación no lo realiza ni sube configuraciones a terceros.

## 6. Evidencias y límites

Guardar por ejecución la versión de la suite, revisión/artefacto del OP, plan/variantes, formato de access token y resultado de **cada módulo**. Un módulo no ejecutado, interrumpido o sin evidencia nunca es un aprobado. Los avisos, revisiones y omisiones conservan su motivo; los criterios del expediente se contrastan con las instrucciones oficiales vigentes antes de solicitar certificación.

La revisión y ejecución de OID-03 distinguen:

- UserInfo por cuerpo: capacidad opcional no habilitada. El [módulo oficial](https://gitlab.com/openid/conformance-suite/-/blob/bc8674283d8f78f5b8e7e5a9348eb4d44e1a49c9/src/main/java/net/openid/conformance/openid/OIDCCUserInfoPostBody.java) acepta el rechazo con un aviso. No es un fallo obligatorio de Core.
- Reuso de código: corregido con vínculo a la familia, revocación persistida pese a `invalid_grant` y regresiones de aislamiento, expiración, rotación y concurrencia. El [módulo tras 30 s](https://gitlab.com/openid/conformance-suite/-/blob/bc8674283d8f78f5b8e7e5a9348eb4d44e1a49c9/src/main/java/net/openid/conformance/openid/OIDCCAuthCodeReuseAfter30Seconds.java) comprueba la recomendación; el [ADR 0009](adr/0009-reuso-codigo-y-suite-oficial-local.md) documenta el contrato.
- Claims de `profile`: se devuelven los datos disponibles; no se inventan nombre completo, fotografía, fecha de nacimiento ni otros atributos para eliminar un aviso.
- `claims` esencial: no se anuncia negociación por claims y puede ignorarse; el aviso se conserva. EXT-06 mantiene su implementación por cliente.
- `acr_values`: se acepta la petición sin fabricar un `acr`. La omisión del claim recomendado deja un aviso; niveles de garantía y step-up siguen en MFA-03.

El smoke local de OID-01 cubre una base de interoperabilidad. El incremento posterior [OID-02](history/PLAN_ACCION_AVANCE_OID02_2026-10-15.md) añade el RP servidor y la API independientes, rotación de JWKS y logout, conforme al [ADR 0008](adr/0008-rp-y-api-independientes.md). SDK productivo y revalidación final OID-04 mantienen sus propias tareas.
