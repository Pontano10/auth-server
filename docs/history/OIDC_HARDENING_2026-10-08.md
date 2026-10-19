# OpenID Connect: correcciones y nueva evaluación

Actualización del 8 de octubre de 2026 sobre `auth-server`, `auth-rs-lib` y `C:/Dev/Proyectos/Release/portal-admin`. El proyecto está en preproducción: se han retirado compatibilidades antiguas innecesarias y se conserva la instalación desde una base vacía con `db/schema.sql`. Los informes anteriores permanecen como evidencia histórica.

El resultado es una implementación del perfil **Authorization Code, clientes registrados previamente y response mode query**, con PKCE y las extensiones del producto integradas. Los seis hallazgos de la [revisión ampliada](OIDC_DEEP_REVIEW_2026-10-08.md) están corregidos y tienen regresiones. La validación posterior ha descubierto y corregido también la entrada del portal y la normalización del usuario en los controles de contraseña. Las pruebas locales acreditan los comportamientos indicados; no constituyen certificación OpenID ni un porcentaje de cumplimiento del conjunto de sus especificaciones.

## Hallazgos cerrados

| Hallazgo | Corrección aplicada | Evidencia |
| --- | --- | --- |
| R1: cliente del formulario sustituía al cliente validado y desviaba contadores/políticas | El cliente se obtiene exclusivamente de una transacción de autorización validada e inmutable. El formulario de login necesita su `transaction_id`; un `client_id` de otra aplicación no lo sustituye | Regresión con dos aplicaciones: un fallo incrementa el contador de la aplicación original y deja intacta la otra; login sin transacción y credenciales duplicadas rechazados |
| R2: cliente desconocido producía excepciones fuera de MVC | Validación en el filtro, excepción tipada y respuestas controladas en filtro/handlers/advice. Los fallos de base de datos o proveedor producen un 503 genérico, sin credenciales ni detalles internos | Tests de clientes inexistentes/eliminados y fallo de infraestructura; Tomcat real devuelve dos 302 a login con `error=session`, sin excepciones del servlet |
| R3: valores vacíos en token no equivalían a omitidos | Normalización del valor exactamente vacío antes del binding. Los obligatorios ausentes devuelven `invalid_request`; un refresh con `scope=` conserva los scopes de la concesión | Regresiones de `code`, `redirect_uri`, `refresh_token`, scope vacío y control de parámetro ausente |
| R4: gramática de scope distinta en autorización y refresh | Parser único con la gramática ASCII de OAuth, validación antes de comparar permisos y representación canónica | Autorización rechaza tabuladores/saltos de línea; refresh conserva la concesión o acepta únicamente un subconjunto |
| R5: fallo de BroadcastChannel impedía arranque o logout | Construcción, envío y cierre tolerantes a excepciones; limpieza local antes de notificar; navegación y cierre remoto gestionados. Un fallo de navegación permite reintentar el cierre | Tests de constructor/envío/cierre fallidos, mensaje recibido, recuperación tras navegación fallida y cierres simultáneos |
| R6: verificador usaba e3-front | Ruta configurable con `portal-admin` como valor por defecto; scripts reales de Angular, Node/npm adecuados, auditoría de dependencias y escaneo de los tres repositorios | Runner completo, contrato, formato, tipos, lint, tests, build, Chromium y escáneres |
| R7: la entrada `/portal-admin/` devolvía 404 | Entradas con y sin barra resueltas explícitamente a `index.html`; los assets inexistentes mantienen 404 | Regresión MVC y prueba del portal con servidor real |
| R8: username con espacios/tabuladores omitía el contador de contraseña | Controles, contador y autenticación de Spring emplean el mismo username recortado; la contraseña conserva su valor exacto | Dos regresiones fallaban antes por ausencia de contabilización; tras la corrección comprueban contador y bloqueo por aplicación |

La interpretación de valores vacíos y la sintaxis de scope siguen [RFC 6749 §3.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.2) y [§3.3](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.3). No se recortan secretos, códigos, state ni redirects. Los controles de token desconocido en revocación y de token inactivo en introspección mantienen sus respuestas 200, compatibles con [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.2) y [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2).

## Otras mejoras de implementación

Cada autorización guarda sus propios parámetros, usuario, consentimiento y retos MFA. El ID explícito caduca a los diez minutos y se permiten hasta diez transacciones pendientes por sesión. Se han eliminado el alias de último flujo, los SavedRequest y los overloads que permitían continuar sin un contexto explícito. El RP inicia `/authorize` con los parámetros habituales: `transaction_id` pertenece a las páginas internas del proveedor y no exige adaptar el protocolo del cliente.

Las operaciones de una misma sesión coordinan lectura, gates y emisión del código. Dos peticiones concurrentes sobre una continuación tienen un único ganador. Los formularios de MFA, contraseña y consentimiento comprueban que la identidad autenticada corresponde a la transacción. Una autenticación nueva limpia la evidencia de gates anteriores; cambiar contraseña exige credenciales nuevas para los flujos pendientes. Cancelar MFA o consentimiento termina solo la autorización elegida y devuelve `access_denied` con su state.

Se retiraron búsquedas de tokens/códigos en texto plano, comparaciones legacy, recuperación implícita de claves privadas sin cifrar, familias de refresh sin vinculación y reconstrucción automática de tarjetas de coordenadas sin metadatos de enrolamiento. La revocación se limita a la familia de la concesión. Una tarjeta con metadatos inválidos exige enrolamiento válido. La operación administrativa explícita de cifrado de claves existentes se conserva como herramienta de reparación.

Se centralizaron el parsing OAuth/scopes, los detalles de consentimiento y los fixtures comunes de integración. Las suites ya no heredan y ejecutan duplicados de los tests de flujo. Se simplificó el JavaScript de MFA, se eliminó la coordenada ficticia tras un error, se controlaron errores de carga y se corrigió la duplicación del contexto en redirects MVC. El bloqueo MFA se muestra y permite cancelar. Las páginas de contraseña conservan los caracteres de la credencial y el portal comparte el tratamiento de navegación fallida.

El recolector de evidencias también usa el portal extraído y resultados reales XML/JSON/log, sin cantidades de tests fijadas en el código. Se distinguen pruebas fallidas, omitidas, ausentes y errores de arranque; los informes requeridos ausentes impiden dar la verificación por pasada. La salida habitual queda en `target/security/evidence`, sin sobrescribir la auditoría histórica.

El dispatch ERROR permite mostrar el estado HTTP real de un error. Las peticiones normales continúan sujetas a sus reglas de seguridad; esto ha permitido detectar el 404 de entrada del portal durante la validación con navegador.

La normalización de username se limita al formulario interno y coincide con `UsernamePasswordAuthenticationFilter`: evita que el contador y el filtro consulten una cuenta distinta de la usada para autenticar. Se corrigió además un carácter dañado en el prompt de la herramienta Argon. Esto no modifica las credenciales ni el parsing de parámetros OAuth.

## Igualdades con OpenID Connect y OAuth

| Área | Comportamiento comprobado | Valoración |
| --- | --- | --- |
| Autorización | GET/POST, `response_type=code`, scope `openid`, redirects registrados con comparación exacta y state conservado | Perfil Code implementado |
| Canje | Código ligado a cliente, usuario, redirect y PKCE S256; consumo único | Binding y rechazo de reutilización |
| ID token | JWT firmado, issuer, subject, audiencia del cliente, tiempos, nonce, `at_hash` y evidencia real `auth_time`/`amr` | Identidad separada del token de acceso |
| Discovery/JWKS | Endpoints y capacidades anunciadas, Code/query/S256, subject public, claves públicas y algoritmos asimétricos soportados | Capacidades coherentes con el perfil publicado |
| UserInfo | GET/POST bearer, identidad y claims según scope; sujeto consistente con el ID token | Integración estándar |
| Interacción | none/login/consent/select_account, `max_age`, consentimiento y `id_token_hint` validado | Interacción antes del código; select_account ofrece entrada con otra cuenta |
| Cliente OAuth | Basic/post para confidenciales, público sin secreto con PKCE | Autenticación del cliente separada del usuario |
| Parámetros/errores | Duplicados rechazados, vacíos de token omitidos, scope ASCII compartido; callback de error solo con cliente/redirect validados | Correcciones de interoperabilidad incorporadas |
| Refresh | Rotación, control concurrente de familia, detección de reutilización, expiración absoluta y scopes reducidos | Conserva la autenticación y el recurso de la concesión |
| Portal RP | oauth4webapi, validación de firma/issuer/audiencia/tiempos/nonce/hash, UserInfo del mismo sujeto y continuidad de refresh | Tokens solo en memoria; admite refresh sin ID token nuevo |

El contraste usa [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html), [Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html) y las recomendaciones de [OAuth Security BCP](https://www.rfc-editor.org/rfc/rfc9700.html). Un ID token nuevo en refresh es opcional; si se emite debe mantener la autenticación original. [Core §12.2](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse).

## Diferencias y capacidades fuera del perfil

| Capacidad | Estado actual y alcance |
| --- | --- |
| Implicit/Hybrid y otros response modes | Solo Code/query. No se anuncian fragment ni form_post; los modos no soportados/ambiguos terminan sin emitir código ni usar un modo supuesto |
| Registro dinámico | Clientes registrados mediante administración. El perfil de proveedor con registro dinámico tiene requisitos adicionales que esta implementación no acredita |
| Request Objects, request_uri, claims requests | Desactivados en metadata; request/request_uri tienen errores explícitos. No se consulta una URI suministrada por el cliente |
| display, ui_locales, claims_locales, acr_values, login_hint | Parámetros tolerados sin una negociación completa de idioma, UI, identidad o nivel de autenticación. No se promete un ACR concreto |
| Firma, privacidad y UserInfo | Selección de algoritmo global; RS256 soportado. Sin negociación por cliente, subjects pairwise, ID tokens cifrados ni UserInfo firmado |
| resource | Un recurso entre las audiencias registradas; puede usar IDs internos. No admite varios resource ni acredita el perfil completo RFC 8707 |
| Logout | Endpoint RP-Initiated con hint/redirect validado y confirmación CSRF. No implementa front-channel/back-channel ni cierre coordinado de todos los RPs |
| Clientes nativos | Redirect privado/loopback registrado exacto. Sin excepción de puerto variable de RFC 8252 |
| Autenticación avanzada | Sin private_key_jwt, PAR, DPoP/mTLS ni client_credentials |
| Portal administrativo | Restricción deliberada de origen/prefijo confiables y refresh rotatorio; alcance de RP del producto |
| Varias instancias | Familias de refresh y claves coordinadas en base de datos; sesiones HTTP y límites por IP locales. Pendiente infraestructura compartida y validación entre nodos |

OIDC permite registrar clientes por acuerdo previo. Los requisitos mínimos de parámetros opcionales y los perfiles básicos/dinámicos se distinguen en [Core §15](https://openid.net/specs/openid-connect-core-1_0.html#ImplementationConsiderations). Soportar otros algoritmos asimétricos mediante configuración no elimina el soporte de RS256; para interoperabilidad inicial se recomienda configurarlo y acordar cualquier otro algoritmo con los RPs. Estas capacidades ausentes son límites explícitos, no funciones implementadas por omitirlas de Discovery.

## Ampliaciones útiles que se conservan

MFA por correo/coordenadas, políticas e historial de contraseña, bloqueos por aplicación, auditoría, cifrado de secretos y claves, digests de credenciales, consentimiento y administración son funciones del proveedor. Se integran antes de emitir el código y preservan la semántica del intercambio de identidad.

PKCE, introspección, revocación y JWT de acceso son extensiones o perfiles OAuth; RP-Initiated Logout tiene su especificación OpenID. Conviene conservarlos aunque no formen parte del texto principal de Core. Los roles por aplicación, permisos de endpoints y `auth-rs-lib` pertenecen a la autorización del producto. El claim propio `urn:construk:auth:authorization:v1` restringe roles a la aplicación del recurso. Los customizers no pueden reemplazar los claims estructurales protegidos. `email_verified` sigue siendo false hasta disponer de verificación real.

El formato de access token se configura con prioridad **cliente → aplicación → global**. Aplicación y cliente aceptan `INHERIT`, `OPAQUE` o `JWT`; el global acepta `OPAQUE` o `JWT`. La API y el portal permiten elegirlo y restaurar la herencia. El ID token sigue siendo JWT firmado y el refresh sigue siendo opaco. La resolución se realiza en cada emisión, incluido refresh, y no transforma tokens ya emitidos.

| Formato | Ventaja | Condición operativa |
| --- | --- | --- |
| OPAQUE | Introspección central con estado actual de revocación, bloqueo y roles | La API consulta al proveedor; su caché define el retraso observable |
| JWT | Verificación local con JWKS; `typ=at+jwt` y audiencia de recurso | La verificación local observa la instantánea firmada hasta caducar; requiere consulta o mecanismo adicional para revocación inmediata |

Ambos pueden introspectarse y revocarse. El formato del access token es compatible con OIDC, que define el ID token como evidencia de identidad. El perfil JWT usa los claims de [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html). El consumidor debe validar firma/algoritmo, issuer, audiencia, expiración y tipo, y separar ID tokens de bearer. `auth-rs-lib` resuelve políticas; configurar validación bearer y audiencia sigue correspondiendo al resource server. Los detalles están en la [guía de configuración](../OIDC_CONFIGURATION.md).

## Validación reproducible

El resultado detallado se guarda en [oidc-hardening-results.json](../audit/oidc-hardening-results.json). Incluye tests, escáneres, regresiones y límites de ejecución. Las verificaciones usan H2/MariaDB efímeras, correo simulado y Chromium; no se han aplicado cambios a una base de producción.

| Verificación | Resultado |
| --- | --- |
| Java, suite habitual | 243 tests; 0 fallos, errores u omisiones |
| MariaDB, esquema final y cuatro suites | 95 tests; 0 fallos, errores u omisiones |
| auth-rs-lib | 16 tests; 0 fallos, errores u omisiones |
| Portal, unitarios | 37 tests en 13 archivos; todos pasan |
| Chromium, páginas del servidor | 8 tests; todos pasan |
| Chromium, portal con OP simulado | 30 pasan; 3 de administración real se omiten en este modo |
| Chromium, portal con servidor real | 11 pasan; 22 manipulaciones del OP se omiten en este modo |
| Recolector Python | 4 tests; todos pasan |
| Runner de seguridad | 21 comprobaciones; todas con exit code 0 |
| JaCoCo, sin exclusiones adicionales | 94.57% de líneas; 90.33% de ramas; gates de 90% superados |
| SpotBugs/FindSecBugs | 267 avisos: 0 de prioridad alta, 85 media y 182 baja; análisis completo |
| OSV | 130 paquetes del servidor y 34 de la biblioteca; consultas completas, 0 coincidencias |
| npm audit, runtime e inventario completo | 0 vulnerabilidades notificadas; gate low |
| Gitleaks, fuentes de los tres repositorios | 0 hallazgos con la configuración registrada |
| Tomcat real, login sin cliente/contexto válido | Dos 302 controlados; 0 excepciones del servlet |

El análisis estático conserva avisos informativos y de prioridad media/baja: incluyen endpoints, fuentes de entrada, referencias a beans y puntos de redirect revisables. Pasar su gate de prioridad alta no equivale a eliminar cada aviso ni a demostrar ausencia de vulnerabilidades. Las consultas de dependencias y el escaneo de secretos cubren el inventario y configuración registrados en esta fecha.

La siguiente frontera de validación es la suite oficial de conformidad para el perfil elegido, un RP independiente y un despliegue público con HTTPS/proxy. También requieren pruebas específicas la pérdida de un nodo, sesiones compartidas y el proveedor SMTP real. No se atribuye a los resultados locales una certificación o garantía de ausencia de cualquier fallo.

## Archivos principales para revisar

- [PreAuthContext](../../src/main/java/es/construk/authserver/web/PreAuthContext.java), [AuthHandlers](../../src/main/java/es/construk/authserver/web/AuthHandlers.java) y [LoginLockCheckFilter](../../src/main/java/es/construk/authserver/web/LoginLockCheckFilter.java): binding del login y sesión.
- [OAuthParameters](../../src/main/java/es/construk/authserver/util/OAuthParameters.java), [OAuthScopes](../../src/main/java/es/construk/authserver/util/OAuthScopes.java) y [TokenService](../../src/main/java/es/construk/authserver/service/TokenService.java): parsing compartido, emisión y rotación.
- [OidcRobustnessTest](../../src/test/java/es/construk/authserver/OidcRobustnessTest.java): regresiones del análisis ampliado y entrada del portal.
- [AuthService](../../../portal-admin/src/app/auth/auth.service.ts) y [OidcSession](../../../portal-admin/src/app/auth/oidc-session.ts): cierre recuperable y sincronización opcional.
- [verify_security.ps1](../../scripts/verify_security.ps1), [verify_mariadb.ps1](../../scripts/verify_mariadb.ps1) y [verify_browser.ps1](../../scripts/verify_browser.ps1): reproducción de checks.

