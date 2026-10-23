# ADR 0003: perfil OIDC, personalización y límites de autorización

Fecha: 2026-10-15. Estado: **aceptado**. Cierra las decisiones de BAS-04; las garantías futuras se identifican con su tarea de implementación.

Implementación posterior: el [ADR 0004](0004-barreras-revocacion-y-aislamiento.md) concreta y entrega el núcleo de SES-03. Las referencias a SES-03 pendiente en este documento describen el estado al aceptar BAS-04; la API/interfaz de cierre sigue en SES-04 y step-up/consumidores conservan sus tareas.

## Perfil objetivo y catálogo de capacidades

El perfil interno inicial se denomina **construk-code-v1**: OIDC Core 1.0 con Authorization Code, respuesta `query`, PKCE S256 y clientes registrados administrativamente. El subject es público por defecto y puede configurarse como pairwise por cliente cuando está configurada la clave del servidor. Se exige HTTPS en el despliegue; HTTP de loopback es una excepción exclusiva de desarrollo. Este nombre no es un perfil ni una certificación de OpenID Foundation. OID-01 debe seleccionar y versionar el plan oficial aplicable; OID-02/OID-03 contrastarán el comportamiento con implementaciones independientes y corregirán desviaciones.

| Capacidad | Contrato y estado |
| --- | --- |
| Autorización y token | Code y refresh, sin implicit, hybrid, password ni client_credentials. Cliente público: PKCE obligatorio; confidencial: autenticación registrada y PKCE cuando se exige o se envía un challenge |
| Autenticación de cliente | `client_secret_basic`, `client_secret_post` y `none` para públicos; una petición no puede mezclar mecanismos |
| Discovery y JWKS | Metadata del perfil efectivo, claves públicas publicadas y sin secretos. Las seis familias de algoritmos anunciadas cuentan con pruebas criptográficas; no significan seis claves activas simultáneas |
| ID token | JWT firmado, audiencia del cliente, nonce cuando procede, `auth_time`/`amr` derivados de evidencia y `at_hash`. RS256 es el algoritmo objetivo inicial de interoperabilidad |
| Algoritmos adicionales | El motor soporta RS256/384/512 y ES256/384/512. Actualmente hay una clave activa global y no hay selección de algoritmo por cliente. Para el perfil inicial se activa RS256; cambiar de algoritmo global exige acuerdo con todos los RPs. La negociación/registro y su adecuación al plan oficial se verifican en OID-01/OID-03; no se presume soporte de negociación por anunciar algoritmos |
| Scopes e identidad | `openid`, `profile`, `email`, `offline_access`; datos limitados al scope. `email_verified=false` hasta verificar realmente el correo vigente (REC-02) |
| UserInfo | GET/POST con bearer activo, sin aceptar ID tokens como access tokens |
| Renovación | Refresh opaco, rotación, reutilización detectada, propietario y fecha absoluta original preservados; reducción de scope sin ampliación de la concesión |
| Estado online | Introspección de OPAQUE y JWT, revocación por cliente propietario y comprobación de estado persistido |
| Logout | Confirmación con CSRF y validación del hint/redirect. El cierre normal del OP no revoca automáticamente el acceso offline |
| Ampliaciones compatibles | Roles por aplicación, recurso único seleccionado, políticas de contraseña/MFA, provisión acotada, marca y claims con namespace. No se presentan como obligaciones OIDC |
| Subjects | `public` por defecto; `pairwise` por cliente y sector cuando se configura `OIDC_PAIRWISE_SUBJECT_SECRET`. Discovery refleja la disponibilidad real; una política ya usada queda bloqueada para preservar el `sub` |
| Fuera del anuncio actual | Request Objects/JAR, Request URI, claims requests, PAR, DPoP, registro dinámico y Session Management iframe. Discovery no anuncia una capacidad futura por estar planificada |

OIDC permite un access token opaco: el ID token es el artefacto de identidad. El formato de acceso y su política de autorización son decisiones separadas del protocolo de login. El parámetro `resource` actual selecciona exactamente una audiencia registrada; no implica soporte completo de RFC 8707 ni múltiples recursos por token.

## Invariantes y personalización

| Aspecto | Personalización admitida | Límite obligatorio |
| --- | --- | --- |
| Access token | Formato **cliente → aplicación → global**; INHERIT en los dos primeros niveles | Resultado OPAQUE/JWT; el global no admite INHERIT. Cambio aplicable a nuevas emisiones, incluido refresh |
| Vida de acceso | TTL del cliente entre 1 y 86.400 s | JWT: mínimo entre TTL del cliente y techo global; OPAQUE conserva el TTL del cliente |
| Techo JWT | `oidc.jwt-access-token-max-lifetime-seconds`, entorno `OIDC_JWT_ACCESS_TOKEN_MAX_LIFETIME_SECONDS` | Por defecto 300 s; configurable entre 60 y 3.600 s; no admite desactivarlo. Se aplica por igual a firma, persistencia y `expires_in` |
| ID/refresh | TTL registrado de ID token y límite absoluto del refresh | El techo JWT de acceso no cambia ninguno. ID siempre firmado y refresh siempre opaco |
| Claims adicionales | Beans `AccessTokenClaimsCustomizer`; nombres propios, preferiblemente URI/versionados | No sobrescribir claims del protocolo, evidencia de autenticación ni claims de otra extensión; colisiones abortan emisión sin depender del orden |
| Claims protegidos | Generación exclusiva del núcleo | `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `client_id`, `scope`, `cnf`, `auth_time`, `amr`, `acr`, `sid`, `email_verified` |
| Autorización por aplicación | Roles del sujeto en la aplicación de la audiencia seleccionada | Una extensión no puede sustituir `urn:construk:auth:authorization:v1`; se detecta la colisión con el generador integrado. Scopes/roles no autorizan recursos ajenos |
| Factor/política | Nuevos métodos y reglas de contraseña/MFA | Evidencia del mismo usuario/transacción, reto de un solo uso, sin fabricar nivel de garantía. MFA por correo no se equipara a una passkey resistente a phishing |
| Branding y portal | Marca, recursos locales, cliente/issuer/rutas registradas | No relajar CSRF, cookies, CSP, redirects exactos, audiencia, firma, state, nonce o aislamiento para personalizar la UI |
| Nueva capacidad | Implementación, pruebas positivas/negativas y contrato de despliegue | Solo después se añade a Discovery; una bandera o documento no habilita por sí solo un protocolo |

El contrato de claims se aplica a JWT de acceso, también en refresh. OPAQUE no ejecuta estas extensiones JWT; sus claims online proceden de los servicios de identidad/autorización del servidor. Una extensión de código es de confianza: estas validaciones evitan errores y colisiones, pero no aíslan código hostil con acceso al proceso o la base.

## Latencia y cachés

Se adopta la siguiente política. «Inmediato» significa **la siguiente comprobación online iniciada después del commit, contra la base primaria**, sin caché positiva de bearer. No cancela peticiones ya autorizadas, efectos ya confirmados ni conexiones de larga duración: esas operaciones necesitan controles en sus puntos de efecto o revalidación propia.

| Consumo | Límite acordado | Estado de implementación |
| --- | --- | --- |
| API administrativa del OP y UserInfo | Estado online en cada petición, ambos formatos, sin caché positiva; rechazo si el estado no se puede validar | Implementado y probado; la administración exige además audiencia administrativa, roles y propiedad/ámbito en backend |
| API externa con acciones privilegiadas | Introspección por petición, sin caché positiva de token ni de políticas; fallo de consulta deniega | Contrato para SDK-01/02/03 y sus ejemplos; no se presupone configurado en consumidores externos |
| API ordinaria con JWT local | Validar firma/algoritmo, issuer, audiencia, `typ=at+jwt`, tiempos y permisos. Ventana residual tras revocar: `max(0, exp - commit) + tolerancia de reloj` | El emisor limita `exp - iat` a 300 s por defecto (máximo configurable 3.600). SDK-02/04 debe probar el consumidor independiente y su tolerancia |
| Tolerancia del consumidor | Objetivo máximo 60 s; clocks sincronizados. Con los defaults, cota conservadora JWT: 360 s | Política del consumidor, no configuración remota impuesta por el OP. Una tolerancia mayor invalida esa cota |
| Caché de introspección en recursos ordinarios | Desactivada por defecto en el perfil objetivo. Si el consumidor la añade, contrato explícito y vencimiento nunca posterior a `exp` | SDK-01/02. El OP no ofrece ni anuncia una invalidación push de cachés |
| Políticas de endpoints en auth-rs-lib | TTL ordinario máximo objetivo 300 s; para privilegios TTL=0, `failClosed=true`, sin usar una respuesta expirada | Hoy la biblioteca permite configurar TTL, usa 300 s por defecto y no prolonga snapshots expirados. Validación del techo/perfil y ejemplos pendientes de SDK-03 |

La caché de reglas de endpoints es distinta de validar el bearer y de resolver roles. Un consumidor que verifica JWT localmente conserva la instantánea de roles hasta que caduque el token. Las reglas dinámicas no convierten esa instantánea en estado actual. No se publican garantías sobre APIs externas que aún no cumplen este contrato.

Reducir el techo solo afecta a tokens emitidos después del cambio. Los JWT anteriores pueden seguir siendo aceptados localmente hasta su `exp` y tolerancia. El OP ya los puede rechazar por introspección. Para un cambio urgente, los recursos deben usar comprobación online; cambiar el formato o la clave no sustituye un protocolo de revocación.

## Acciones privilegiadas y ámbito

Se consideran privilegiadas la gestión de claves/secretos/clientes, la asignación de roles administrativos, el cambio de factores o recuperación, el cambio de correo/contraseña y el cierre global de sesiones. No basta con tener una cookie OP ni con haber obtenido un ID token.

La decisión objetivo para MFA-03 es exigir autenticación con antigüedad máxima de **300 s** y un factor admitido por la política de la operación, vinculado al sujeto, sesión y acción. La recuperación de factores requiere un procedimiento de garantía equivalente (REC-04), sin eliminar MFA silenciosamente. **Step-up por acción todavía no está implementado**; BAS-04 fija su contrato, no lo cuenta como protección actual.

| Actor | Alcance admitido |
| --- | --- |
| Usuario | Su perfil y accesos, con comprobación de sujeto en backend; no escoge otra identidad desde un formulario |
| Administrador de aplicación | Clientes, membresías y permisos de las aplicaciones donde es administrador; sin recuperación global ni cierre de sesiones de otras aplicaciones |
| Superadministrador | Operaciones globales expresamente expuestas, auditadas y sujetas a los controles de operación. Su rol no vuelve innecesario el step-up objetivo |
| Cliente OAuth | Sus concesiones/credenciales; audiencia y scopes registrados. La provisión exige lista explícita y queda en su aplicación |
| Recuperación global | Credenciales de identidad y sesiones alcanzadas, separadas de roles/membresías de aplicación. REC-03/04 definirán retos de propósito único, límites y recuperación de factores |

## Semántica que debe completar SES-03

| Acción | Efecto acordado |
| --- | --- |
| Revocar una concesión | Cerrar su familia y credenciales. No cerrar otras concesiones ni prohibir una autorización nueva expresamente válida |
| Retirar consentimiento de un cliente | Revocar sus concesiones existentes, invalidar códigos y obligar a consentimiento nuevo; una continuación aprobada antes no debe reutilizar ese consentimiento |
| Logout normal/caducidad OP | Cerrar la autenticación OP y rechazar códigos aún ligados a ella. Conservar concesiones offline válidas |
| Cerrar dispositivo/OP explícitamente | Cerrar la OP seleccionada, bindings, concesiones asociadas y continuaciones de esa sesión, incluidas las offline alcanzadas por la acción explícita |
| Cierre global/bloqueo/recuperación | Barrera persistida por sujeto, revocación de todas las OP/concesiones/códigos/continuaciones alcanzadas. Nueva autenticación válida posterior se distingue de evidencia anterior |

SES-02 ya aporta agregados, bloqueo por sujeto y verificación de OP en emisión. El cierre explícito por dispositivo/global y la carrera entre retirar consentimiento y continuar un flujo siguen pendientes de SES-03/04/06. No se presentan como terminados por documentar estas decisiones. Se preserva el orden de locks usuario → OP/binding o familia/concesión → credencial; no se hace red externa bajo esos locks.

## Evidencia y referencias

`ProtocolPolicyTest` contrasta Code/refresh OPAQUE/JWT, TTL corto, cambio de formato, expiración consistente, revocación online y firma todavía válida offline. `TokenPolicyTest`, `ConfigurationBoundaryTest` y `AccessTokenClaimsTest` cubren herencia, límites y extensiones. `PemAndJwtContractsTest` verifica criptográficamente los seis algoritmos anunciados. Estas pruebas no equivalen al consumidor independiente de OID-02/SDK-04 ni a la suite oficial.

- [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html), [Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata) y [metadata de cliente](https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata).
- [RFC 7009, límites de revocación de tokens autocontenidos](https://www.rfc-editor.org/rfc/rfc7009.html#section-3).
- [RFC 9700, protección de refresh tokens](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14).
- [Procedimiento de certificación OpenID Foundation](https://openid.net/certification/), pendiente de ejecución.
