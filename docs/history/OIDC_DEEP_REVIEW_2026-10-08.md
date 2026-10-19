# OpenID Connect: revisión ampliada del 8 de octubre de 2026

> Estado histórico anterior a las correcciones. Los seis hallazgos reproducidos aquí están resueltos en el [informe de cierre y nueva validación](OIDC_HARDENING_2026-10-08.md). La autorización del usuario para romper compatibilidad en preproducción sustituye las recomendaciones de migración de este documento.


## Dictamen

El proyecto implementa buena parte del perfil **OpenID Connect Authorization Code**, reforzado con **PKCE S256**, clientes registrados previamente y response mode `query`. Las correcciones de la revisión anterior siguen presentes. La nueva inspección encuentra **seis áreas pendientes**, incluyendo dos desviaciones del tratamiento de parámetros OAuth, un desvío de los contadores de contraseña y excepciones del login que escapan a sus handlers.

Por tanto, el resultado es **compatibilidad amplia con el perfil elegido, con defectos pendientes**. No se acredita conformidad completa ni certificación. Un porcentaje global sería engañoso: Core, Discovery y las extensiones tienen distintos requisitos obligatorios y opcionales; la cobertura de código tampoco mide conformidad.

Se revisaron `auth-server`, `auth-rs-lib` y **`C:/Dev/Proyectos/Release/portal-admin`**, que sustituye a `e3-front`. Esta ejecución conserva la implementación: solo añade evidencias e informes. Se compararon los SHA-256 de los 315 archivos inventariados en la revisión anterior, sin cambios. No se modificaron datos de producción.

## Hallazgos reproducidos y prioridad

### R1 — P1: el formulario puede desviar la política y el contador de contraseña

En [RequestCacheUtils.java](../src/main/java/es/construk/authserver/web/RequestCacheUtils.java#L19), el `client_id` directo del POST tiene prioridad sobre la autorización guardada. Un login iniciado para la aplicación A puede enviar el cliente de B. [AuthHandlers.java](../../src/main/java/es/construk/authserver/web/AuthHandlers.java#L77) registra el fallo usando B, y el filtro consulta también ese cliente.

La prueba comienza con una autorización válida para A, conserva su SavedRequest y envía una contraseña incorrecta junto al cliente de B. Resultado: **A tiene 0 intentos; B tiene 1**. Así se puede eludir la acumulación de intentos para A y aplicar la política de otra aplicación. El límite por IP reduce la frecuencia, pero no sustituye ese control por usuario/aplicación. El controlador de autorización vuelve a comprobar los bloqueos antes del código: la prueba acredita el desvío del control de contraseña, no una emisión de tokens sin autenticación.

Corrección: resolver el cliente de la continuación validada de esta transacción y vincularlo de forma estable al login. Un parámetro de formulario no debe sustituirlo. Rechazar las contradicciones y probar cliente, aplicación y transacción tanto en éxito como en fallo.

### R2 — P2: cliente desconocido provoca excepciones fuera de MVC

[LoginLockCheckFilter.java](../../src/main/java/es/construk/authserver/web/LoginLockCheckFilter.java#L57) y el failure handler llegan a [SecurityPolicyService.forClient](../../src/main/java/es/construk/authserver/security/SecurityPolicyService.java#L26), que lanza `IllegalArgumentException` si el cliente no existe. El advice de controladores no captura excepciones de estos filtros/handlers.

Se reprodujo con un usuario existente y con uno inexistente. MockMvc, configurado con el servlet path real `/login`, recibe ambas excepciones. Un servidor Tomcat real con H2 aislada registra **dos excepciones sin controlar**; la respuesta observada acaba en **302 a `/login.html`**, por la gestión de seguridad del error. No se observó un HTTP 500 expuesto al cliente en esta configuración.

Corrección: validar existencia y contexto del cliente antes de consultar políticas o contabilizar intentos; devolver un fallo de login controlado. Revisar además el dispatch de errores para que un fallo interno no quede oculto tras un nuevo login. Evitar convertir indiscriminadamente fallos de infraestructura en errores de entrada.

### R3 — P2: los parámetros vacíos de `/token` no equivalen a omitidos

[AuthController.java](../../src/main/java/es/construk/authserver/controller/AuthController.java#L264) exige los parámetros, pero acepta strings vacíos y los servicios los procesan como valores. La regla de [RFC 6749 §3.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.2) exige tratar los parámetros sin valor como omitidos.

| Petición, con cliente válido | Resultado actual    | Resultado requerido                  |
| ---------------------------- | ------------------- | ------------------------------------ |
| `code=`                      | 400 `invalid_grant` | 400 `invalid_request`                |
| `redirect_uri=`              | 400 `invalid_grant` | 400 `invalid_request`                |
| `refresh_token=`             | 400 `invalid_grant` | 400 `invalid_request`                |
| Refresh válido con `scope=`  | 400 `invalid_scope` | Renovación con los scopes originales |

El control con `code` ausente sí devuelve `invalid_request`. [TokenService.effectiveScope](../../src/main/java/es/construk/authserver/service/TokenService.java#L329) conserva la concesión si recibe null, pero rechaza el string vacío.

Corrección: normalizar **el valor exactamente vacío** antes del binding/validación del endpoint. Centralizar la regla para los campos OAuth aplicables, incluyendo autenticación de cliente. No recortar arbitrariamente secretos, state, códigos o redirects; un valor compuesto por espacios no equivale automáticamente a un valor omitido.

Los controles de revocación con token desconocido e introspección de token inactivo retornan 200, comportamiento compatible con sus respectivas respuestas. Esta revisión no los cuenta como defectos de conformidad por devolver 200 al recibir el string vacío. [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.2), [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2).

### R4 — P2: autorización acepta una gramática de scope diferente a refresh

[AuthorizationService.java](../../src/main/java/es/construk/authserver/service/AuthorizationService.java#L67) usa `trim().split("\\s+")`. Se emiten códigos para `openid\tprofile` y `openid\nprofile`. El scope original se conserva y se devuelve en tokens; refresh, en cambio, ya valida una expresión más estricta.

[RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.3) define tokens separados por espacio ASCII, con una gramática que excluye tabuladores y saltos de línea. Es un fallo de interoperabilidad y consistencia del parser, sin ampliación de privilegios demostrada por estos dos casos.

Corrección: compartir un parser de scopes que valide esa gramática antes de comparar permisos y persista una representación canónica. Mantener configurable el catálogo de scopes, conservando la sintaxis del protocolo.

### R5 — P2: un fallo del canal entre pestañas bloquea funciones esenciales del portal

[AuthService](../../../portal-admin/src/app/auth/auth.service.ts#L17) construye `BroadcastChannel` sin fallback para una excepción del constructor. En [logout](../../../portal-admin/src/app/auth/auth.service.ts#L79), `postMessage` ocurre antes de iniciar el cierre local. Si lanza una excepción, no se llama a `OidcSession.logout`.

Dos pruebas con fallos **inyectados** reproducen ambos comportamientos. La prueba de control con API ausente sí pasa. No se observó que el navegador normal del despliegue falle; se verifica la tolerancia a excepciones de una dependencia opcional. El estándar HTML contempla `InvalidStateError` al enviar por un canal cerrado; la excepción del constructor es una simulación de un entorno que bloquea/falla al crear la API, no una obligación atribuida a todos los navegadores. [HTML: BroadcastChannel](https://html.spec.whatwg.org/multipage/web-messaging.html#broadcastchannel).

Corrección: crear/cerrar/notificar el canal con fallback, descartar primero la sesión local y gestionar la promesa del cierre remoto. La sincronización entre pestañas debe ser independiente del éxito del logout local.

### R6 — P2: el runner verifica el frontend anterior

[scripts/verify_security.ps1](../../scripts/verify_security.ps1#L34) todavía apunta a `e3-front`. Sus comandos usan las carpetas Nx/Vitest y Rspack anteriores. `-Frontend` y `-Secrets` pueden revisar el proyecto sustituido o fallar si se elimina, y no validan `portal-admin`.

Corrección: hacer configurable la ruta, usar el portal actual y sus scripts Angular, validar su versión de Node/npm y conservar las puertas de pruebas, contrato, build y dependencias. Es un defecto de mantenimiento/cobertura, ajeno a OIDC.

## Igualdades con el estándar

| Área                     | Implementación actual                                                                    | Valoración                                                                |
| ------------------------ | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| Autorización             | `response_type=code`, scope `openid`, GET y POST, redirect registrado exacto, state      | Perfil Code presente; corregir la gramática R4                            |
| Código y canje           | Código ligado a cliente/redirect/usuario, consumo único, PKCE S256                       | Buen binding; PKCE complementa OIDC mediante OAuth                        |
| ID token                 | JWT firmado; issuer, subject, audiencia del cliente, tiempos, nonce, at_hash             | Identidad separada del access token                                       |
| Interacción              | none/login/consent/select_account, max_age, auth_time y amr, id_token_hint validado      | Gates antes del código; select_account usa nueva entrada de cuenta        |
| Discovery/JWKS           | Endpoints y capacidades, code/query/S256, subjects public, claves públicas               | Metadata coherente con el perfil; seis algoritmos asimétricos soportados  |
| UserInfo                 | GET/POST bearer, subject y claims según scope, challenge para token inválido             | Separación de identidad y permisos                                        |
| Refresh                  | Rotación, detección de reutilización, scope reducido, expiración absoluta                | Autenticación original conservada; corregir scope vacío R3                |
| RP administrativo        | oauth4webapi, firma/issuer/audience/tiempos, nonce y continuidad, UserInfo del mismo sub | Refresh sin nuevo ID token admitido; tokens solo en memoria               |
| Autenticación de cliente | Basic/post para confidenciales, público sin secreto con PKCE                             | Separada del login de usuario; R1/R2 afectan a ese login interactivo      |
| Errores                  | Callbacks solo a redirect/cliente validados, state conservado, duplicados rechazados     | Buen control de redirects; quedan los vacíos de token y errores del login |

El contraste utiliza [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html), [Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html) y [OAuth Security BCP, RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html). El refresh sin ID token nuevo es válido según [Core §12.2](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse).

## Diferencias y funciones que no se implementan

| Función                              | Estado                                                                      | Interpretación                                                                    |
| ------------------------------------ | --------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Implicit/Hybrid, fragment/form_post  | Solo Code/query                                                             | Perfil acotado; no es necesario añadir flujos antiguos para este producto         |
| Registro dinámico                    | Registro administrativo previo                                              | Extensión opcional, apropiada para un ecosistema controlado                       |
| Request objects y claims solicitados | request/request_uri/claims desactivados en metadata                         | Sin JAR ni peticiones de claims individuales                                      |
| display/locales/login_hint/ACR       | Tolerancia a parámetros; sin personalización/negociación completa           | Ampliación útil si se necesita; no anunciar ACR sin garantizar los factores       |
| Firma y privacidad                   | Algoritmo de firma elegido globalmente, subject public                      | Faltan selección por cliente, pairwise, JWE y UserInfo firmado                    |
| Resource                             | Un recurso y audiencias registradas, incluidos códigos internos             | Perfil propio restringido; no acredita RFC 8707 completo                          |
| Logout                               | RP-Initiated Logout con redirect/hint y confirmación CSRF                   | Sin front/back channel ni coordinación de todas las sesiones de RPs               |
| Clientes nativos                     | URI privada/loopback con matching exacto                                    | No implementa la excepción de puerto variable de RFC 8252                         |
| Autenticación avanzada               | Sin private_key_jwt, PAR, DPoP/mTLS ni client_credentials                   | Extensiones/grants adicionales, no requisitos de un login web básico              |
| Portal                               | Restricción deliberada a origen/prefijo confiables y rotación de refresh    | RP del producto; no cliente universal para cualquier OP/distribución de endpoints |
| Despliegue horizontal                | Sesión y límites por IP locales; coordinación persistida de familias/claves | Requiere perfil operativo compartido y pruebas entre instancias                   |

La firma RS256 está soportada; Core recomienda su valor por defecto. La ausencia de negociación por cliente es una limitación de configuración, no debe confundirse con una prohibición general de usar otros algoritmos mediante acuerdo previo. [Core: solicitud de token](https://openid.net/specs/openid-connect-core-1_0.html#TokenRequest).

## Ampliaciones que conviene conservar

MFA por correo/coordenadas, historial y caducidad de contraseña, bloqueo por aplicación, auditoría, cifrado de claves privadas, digests de credenciales, consentimiento y administración aportan funciones del proveedor. OIDC regula el intercambio de identidad; estos controles pueden integrarse antes o después sin alterar sus parámetros.

Revocación, introspección y PKCE pertenecen a OAuth y sus extensiones. RP-Initiated Logout tiene su propia especificación OpenID. Son integraciones útiles aunque no pertenezcan al texto principal de Core.

Los roles por aplicación y `auth-rs-lib` son autorización del producto. `IdentityClaims` centraliza profile/email y no marca el correo como verificado sin evidencia. Los claims propios usan **`urn:construk:auth:authorization:v1`**, nombre verificado en el código; no `construk_authz_v1`. Los customizers tienen protegidos los claims estructurales del token. La revisión anterior empleaba ese nombre incorrecto en su explicación y se aclara aquí.

La configuración del formato de access token **ya existe** con prioridad **cliente → aplicación → global**: aplicación/cliente admiten INHERIT/OPAQUE/JWT y el global OPAQUE/JWT. El ID token continúa como JWT firmado y el refresh como credencial opaca. La elección de formato de acceso es compatible con OIDC. La API y el portal permiten configurarlo. Ver [guía de configuración](../OIDC_CONFIGURATION.md).

La introspección de ambos formatos consulta estado actual. Un consumidor que valida JWT solo localmente conoce la instantánea firmada hasta su caducidad; para observar revocación/bloqueos antes necesita consulta o una estrategia distribuida. El cambio de formato afecta a emisiones posteriores, incluido refresh.

## Qué retirar o simplificar

- Actualizar las referencias operativas activas a e3-front y a sus comandos de build. Mantener los informes históricos como evidencia fechada.
- Centralizar parsing OAuth/scopes y la resolución de la transacción de login; actualmente autorización y token aplican reglas distintas y la resolución de cliente admite fuentes contradictorias.
- Reducir gradualmente los overloads antiguos y el alias de último PreAuthContext, después de trasladar todos sus consumidores a transaction_id. Hoy siguen utilizados; quitarlos sin esa migración rompería el flujo de contraseña/login.
- Dar una fecha de retirada a los fallbacks de búsqueda de credenciales legacy. La migración debe verificar datos y revocar/sustituir las credenciales afectadas; no basta con borrar el código.
- Separar el núcleo de protocolo de las políticas del producto mediante puntos de extensión concretos. Evitar que añadir un factor o una marca implique copiar el controlador de autorización.

## Robustez y flexibilidad propuestas

1. **Primero R1–R6:** binding del login, errores controlados, parsers compartidos, fallback del portal y runner actualizado. Convertir los probes fallidos en regresiones de las suites normales cuando se corrijan.
2. **Perfil obligatorio estable:** redirects exactos, PKCE S256, firma/issuer/audience, parámetros y errores estándar, protección de claims y gates. No hacer configurables mecanismos que puedan desactivar estos bindings.
3. **Políticas heredables:** mantener cliente → aplicación → global para formato y ampliar de forma explícita TTLs, factores realmente exigidos, límites, consentimiento, claims adicionales, marca, locales y firma por cliente. Registrar y validar la política efectiva para evitar combinaciones incompatibles.
4. **Extensiones según uso:** ACR ligado a factores completados, pairwise para privacidad, private_key_jwt/PAR para clientes con más exigencia y logout distribuido cuando haya varios RPs. DPoP/mTLS cuando se requiera prueba de posesión.
5. **Operación verificable:** almacenamiento compartido de sesiones/límites, timeouts, observabilidad sin tokens, pruebas de caída SMTP/BD/proxy y de rotación simultánea entre nodos. Las pruebas actuales ya cubren fallo SMTP del challenge MFA con limpieza y respuesta controlada.

El motor propio aumenta el coste de mantener los detalles normativos. Evaluar un proveedor/framework probado es razonable, preservando las políticas útiles mediante adaptadores; una sustitución sin pruebas de gates y persistencia también introduciría riesgo. La siguiente comprobación objetiva es la [suite oficial OpenID del perfil](https://openid.net/certification/), además de un RP independiente y pruebas del despliegue público.

## Evidencia de esta ejecución

| Comprobación nueva                   | Resultado                                                                                   |
| ------------------------------------ | ------------------------------------------------------------------------------------------- |
| auth-server Maven verify             | 247 ejecuciones, 0 fallos/errores; compilación, empaquetado y puerta de cobertura correctos |
| auth-rs-lib Maven test               | 16 pruebas, 0 fallos/errores                                                                |
| portal-admin Angular/Vitest habitual | 29 pruebas, 11 archivos, 0 fallos                                                           |
| Probes de servidor adicionales       | 14 casos: 5 controles pasan, 7 aserciones fallan y 2 excepciones escapan                    |
| Probes de canal del portal           | 3 casos: 1 control pasa, 2 fallos simulados no se toleran                                   |
| Tomcat/H2 aislados, login HTTP       | 2 excepciones registradas; respuesta final 302 genérica en ambos casos                      |
| SpotBugs/FindSecBugs actualizado     | 272 avisos: 0 prioridad 1, 89 prioridad 2, 183 prioridad 3; gate correcto                   |
| Comparación de fuentes anteriores    | 315 hashes iguales; implementación conservada                                               |

Los 11 casos diagnósticos que fallan **no son 11 defectos independientes**. Se agrupan en R1–R5; R6 se demuestra por inspección de la ruta/comandos. El gate de análisis estático solo rechaza prioridad 1: no acredita revisión individual ni ausencia de defectos entre los otros avisos. Estos avisos tampoco son vulnerabilidades confirmadas por su número. Los tests heredados se contabilizan como ejecuciones, no requisitos de certificación.

Se conservaron los probes fuera de las suites habituales, porque documentan problemas pendientes. Las dos primeras aserciones exploratorias de token vacío en revocación/introspección se revisaron contra sus RFC y pasaron a controles; las cifras anteriores corresponden a la ejecución **final** de 14 casos. Una prueba no convierte por sí sola una preferencia de hardening en un requisito normativo.

No se repitieron en esta ejecución las 101 pruebas MariaDB ni toda la batería Chromium de la revisión anterior. No se ejecutó la suite oficial de conformidad, ni un RP externo completo, ni un despliegue público TLS/proxy o multiinstancia. La búsqueda de fallos no garantiza ausencia de todos los defectos posibles.

Fuentes reproducibles: [probes Java](../audit/OidcDeepReviewProbe.java), [probes del portal](../audit/PortalAuthDeepReviewProbe.spec.ts), [login HTTP](../audit/OidcLoginHttpProbe.cjs). Resultados, hashes y comandos: [evidencia estructurada](../audit/oidc-deep-review-results.json). Los logs completos quedan en `.tmp/oidc-deep-review-*` y los XML en `target/oidc-deep-review-*`.
