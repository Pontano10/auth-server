# Análisis OIDC tras MFA-02 (18 de octubre de 2026)

Esta revisión compara el perfil implementado con [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html), [Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html) y las [instrucciones de conformidad para OP](https://openid.net/certification/connect_op_testing/). El perfil objetivo es **Basic OP + Config OP**, con clientes registrados administrativamente, flujo code y modo query. No existe un porcentaje único de cumplimiento: los requisitos dependen de los perfiles y capacidades elegidos.

El [avance MFA-02](PLAN_ACCION_AVANCE_MFA02_2026-10-18.md) integra alta/login, persistencia,
gestión y recuperación limitada de passkeys. La [guía](../WEBAUTHN.md) describe configuración,
evidencia MFA y reutilización SSO. La batería dedicada comprueba usuarios con MFA en OPAQUE/JWT;
la suite oficial conserva su perfil Basic/Config y no certifica WebAuthn ni usa esas passkeys.

El [avance REC-05](PLAN_ACCION_AVANCE_REC05_2026-10-16.md) completa UX y aceptación local de recuperación: errores accesibles, recencia explícita, respuestas perdidas y contexto/marca configurables. La [matriz](../RECOVERY_UX.md) separa pruebas reales de servidor, fallos de transporte inyectados y aceptaciones externas.

El [avance REC-04](PLAN_ACCION_AVANCE_REC04_2026-10-16.md) añade respaldos de un uso y reposición de tarjeta/correo con prueba reciente, doble aprobación, revocación y avisos; la [guía](../FACTOR_RECOVERY.md) delimita permisos y procedimiento externo.

El [avance REC-03](PLAN_ACCION_AVANCE_REC03_2026-10-16.md) completa la recuperación segura de contraseña y sus correcciones de concurrencia e historial; la [guía funcional](../PASSWORD_RECOVERY.md) recoge API, configuración y límites.

El [avance REC-02](PLAN_ACCION_AVANCE_REC02_2026-10-16.md) añade prueba del correo actual, cuotas persistentes, recencia y revocación común; la [guía funcional](../EMAIL_VERIFICATION.md) describe API y portal. El [avance REC-01](PLAN_ACCION_AVANCE_REC01_2026-10-16.md) recoge las notificaciones seguras de identidad, su verificación y límites. El [avance SES-05](PLAN_ACCION_AVANCE_SES05_2026-10-16.md) conserva la propagación del logout y el [avance OID-03](PLAN_ACCION_AVANCE_OID03_2026-10-16.md), la aceptación anterior. El [catálogo](../../config/oidc/conformance-profile.json) clasifica los 39 módulos declarados de los planes; la [guía](../OIDC_CONFORMANCE.md) distingue los 36 aplicables con clientes estáticos, resultados `SKIPPED` y revisiones visuales. Una ejecución local del software oficial no constituye certificación ni valida el futuro despliegue público.

## Coincidencias con el estándar

| Área | Implementación y comprobación |
| --- | --- |
| Discovery | Issuer HTTPS, endpoints, JWKS, response/grant types, autenticación de cliente y capacidades publicadas. Config OP comprueba metadata y claves. |
| Autorización | GET y POST, code/query, redirect exacto registrado, state íntegro, rechazo local sin redirigir a destinos no confiables. |
| Identidad | ID token JWT firmado, issuer, sujeto público, audiencia del cliente, tiempos, nonce cuando se solicita, `auth_time`, `amr`, `at_hash` y `sid` para sesiones web. La firma se verifica también desde clientes independientes. |
| Cliente | `client_secret_basic`, `client_secret_post` y cliente público sin secreto. PKCE S256 obligatorio para públicos y configurable en confidenciales. |
| Sesión | `prompt=none/login/consent/select_account`, `max_age`, evidencia de autenticación y continuidad de identidad. Los hints no sustituyen las comprobaciones de seguridad. |
| UserInfo | GET y POST con bearer en cabecera; sujeto coherente, datos profile/email según scopes y datos disponibles. `email_verified` solo es true tras consumir una prueba de la versión vigente del correo. |
| Tokens | Code de un uso, rechazo de reuso y revocación de su familia; refresh rotatorio con detección de reuso, scopes limitados y expiración absoluta. Introspección y revocación son extensiones OAuth compatibles. |
| Logout | RP-Initiated Logout con hint validado, redirect registrado, state y confirmación protegida por CSRF. El logout SSO ordinario conserva concesiones offline según el contrato explícito. |
| Back-Channel Logout | POST de formulario con Logout Token firmado, `typ=logout+jwt`, issuer, audiencia, `sub`, `sid`, `iat`, `exp`, `jti` y evento estándar, sin nonce. Discovery y registro de destino integrados. |

## Diferencias y capacidades opcionales

| Capacidad | Situación | Consecuencia |
| --- | --- | --- |
| Implicit, hybrid y form_post | No implementados ni anunciados | Fuera del perfil seleccionado; no se habilitan para ampliar artificialmente metadata. |
| Registro dinámico | Registro administrativo | Basic/Config usan clientes estáticos. Dynamic OP conserva su aceptación independiente si se añade. |
| UserInfo con token en cuerpo | Rechazado; cabecera disponible | Transporte opcional. El módulo oficial conserva `WARNING`. |
| Atributos completos de `profile` | Solo los datos reales disponibles | Aviso por atributos ausentes. No se inventan foto, apellidos, nacimiento u otros datos. |
| Negociación de `claims` esenciales | No anunciada, solicitud puede ignorarse | Aviso conservado cuando se solicita `name` sin scope profile. EXT-06 mantiene su implementación futura. |
| Request objects y request_uri | No implementados/anunciados | Rechazo controlado; casos que requieren capacidades ausentes se omiten o conservan revisión visual del rechazo de redirect. |
| ID token sin firma | No ofrecido | No forma parte del contrato del producto. La prueba específica requiere registro dinámico y es inaplicable al perfil estático. |
| Algoritmo por cliente | Motor RS/ES, una clave activa global; laboratorio RS256 | Soporte criptográfico no equivale a negociación por cliente. EXT-06 conserva ese trabajo. |
| UserInfo firmado/cifrado, JWE, pairwise | No ofrecidos | Ampliaciones posibles con un consumidor y contrato concretos; no son resultados de Basic/Config actuales. |
| `acr_values`, display y locales | Hints aceptados sin compromiso de representación/ACR concreto | ACR conserva un `WARNING` por omitir el claim recomendado; no se fabrica un nivel de garantía. No implica traducción ni step-up implementado. |
| Perfil oficial Logout OP | No seleccionado en los planes Basic/Config | SES-05 implementa Back-Channel y lo prueba con un RP independiente; no equivale a ejecutar ni certificar ese perfil oficial. |
| HTTP y cifrado para Back-Channel | Destinos HTTPS y Logout Tokens firmados; sin JWE | Política más estricta que la opción HTTP de clientes confidenciales. No se negocia cifrado ni se anuncia como soportado. |
| Recepción en portal-admin | El portal administra el registro de destino | Su propia recepción requiere un backend/BFF y sigue en BFF-04. Una SPA no adquiere un endpoint de recepción por activar una casilla. |

La aceptación oficial local de este incremento usa **RS256 activo**. No se extiende ese resultado a otras configuraciones globales RS/ES ni a negociación por cliente; cambiar ese contrato requiere configurar expresamente sus consumidores y repetir su aceptación. La lista de algoritmos del motor no demuestra por sí sola ese comportamiento.

## Ampliaciones bien integradas

| Ampliación | Encaje y frontera |
| --- | --- |
| OPAQUE/JWT por cliente → aplicación → global | Personaliza el access token sin cambiar el ID token firmado ni el protocolo de identidad. Ambos admiten introspección, UserInfo y revocación. |
| Roles y políticas por aplicación | Claims de autorización restringidos al recurso; namespace versionado y prevención de sobrescritura de claims reservados. Una aplicación no se convierte por ello en un tenant. |
| Resource/audiencia | Selección exacta de un recurso registrado. No se declara soporte completo de múltiples Resource Indicators. |
| MFA, contraseña y consentimiento | Gates del producto anteriores a la emisión, evidencia real en autenticación y comprobaciones persistidas frente a revocación. El step-up por acción sigue en MFA-03. |
| Passkeys y catálogo de factores | WebAuthn4J verifica contexto, firma, propietario, UP/UV y retos de un uso persistidos. El AMR privado identifica una prueba real; no fabrica ACR, biometría o hardware. Alta/login, gestión, evidencia SSO y recuperación limitada integrados en MFA-02; step-up por acción en MFA-03. |
| Familias, épocas y recibos | Serialización por usuario, detección de reuso y aislamiento de concesiones. Refuerzan el protocolo sin redefinir sus mensajes. |
| Digests, cifrado y protección web | Credenciales persistidas por digest, claves privadas cifradas, cookies Secure/HttpOnly, CSRF, CSP y límites. Son controles de implementación y operación. |
| Portal, branding y administración | Funciones de producto útiles fuera de OIDC. Se mantienen separadas de la confianza en el issuer y de los endpoints del protocolo. |
| Outbox, leases y política de salida | Mejoras de implementación fuera del protocolo. Separan SQL/HTTP, recuperan entregas interrumpidas, limitan reintentos y conectan solo a destinos HTTPS/IP autorizados. No prometen entrega exactamente una vez ni HA. |
| Recuperación de factores | Sin grant nuevo. Los factores heredados permiten contraseña más respaldo con AMR propio. Si la política exige WEBAUTHN, el respaldo solo autoriza re-enrolamiento con UV: no aprueba MFA ni emite tokens. No equivale a prueba de identidad civil. |
| Recuperación de contraseña | Función de producto compatible: respuesta pública genérica, intención cifrada, secreto de un uso y política global; revoca credenciales sin emitir una sesión ni retirar MFA. No es un nuevo grant OIDC ni una forma de recuperar factores. |
| Verificación de correo y recencia | Endpoints propios de producto, sin redefinir OIDC. La prueba controla el claim estándar `email_verified`; el grant persistido aporta autenticación reciente. La dirección nueva invalida retos, prueba y credenciales anteriores. |
| Notificaciones de identidad | MFA por correo y avisos de bloqueo usan la misma outbox, con contenido cifrado, expiración y revalidación antes del envío. Son controles del producto; no añaden mensajes OIDC ni convierten email en un factor resistente al phishing. |

No se ha identificado una ampliación que deba eliminarse por incompatibilidad con OIDC. Los aliases de roles de UserInfo/introspección son una decisión de API propia: se conservan donde los consumidores actuales los utilizan, sin presentarlos como claims estándar. Tampoco hace falta ofrecer todos los flujos o todos los atributos para tener un perfil coherente.

## Corrección y robustez

OID-03 corrige el vínculo ausente entre código consumido y tokens derivados. La revocación sobrevive al error `invalid_grant`, alcanza los descendientes de refresh y funciona después de que expire el plazo de canje del código. Las regresiones prueban ambos formatos, acceso sin refresh, concurrencia, aislamiento de otra concesión del mismo cliente, cliente ajeno, secreto inválido, redirect incorrecto y PKCE erróneo. No se revocan concesiones legítimas ante intentos sin la prueba necesaria.

El laboratorio oficial también ha servido para corregir fallos del propio lanzador: colisión de variantes de Config, método POST, capturas reales y cadencia de autenticación. Esos errores no se atribuyen al OP ni se cuentan como aprobados de protocolo.

También se centraliza la recarga del código y se transforma su borrado concurrente en `invalid_grant`, con una regresión que reproduce la excepción de persistencia antes de la corrección. El helper de errores retorna su tipo OAuth concreto. La prueba de navegador de canje simultáneo exige ahora que su familia quede revocada y utiliza una concesión nueva para probar después el reuso de refresh.

SES-05 añade el cierre común de bindings y la notificación transaccional. Un RP caído no retiene
el bloqueo del usuario ni revierte el logout local. Los reintentos conservan la sesión objetivo;
cada JWT nuevo recibe su propio `jti`, conforme a [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.7).
El RP tolera sesiones ya cerradas y duplicados válidos. La firma usa las claves de ID Tokens,
también cuando el access token es opaco. Son mensajes y responsabilidades diferentes.

El [ADR 0010](../adr/0010-outbox-y-backchannel-logout.md) y la [guía operativa](../BACKCHANNEL_LOGOUT.md)
detallan tiempos, errores terminales y política de red. Esta implementación usa el perfil de
[Back-Channel Logout con errata set 1](https://openid.net/specs/openid-connect-backchannel-1_0.html),
que exige `exp`. El origen y sus IP requieren autorización del operador; el administrador de
la aplicación elige el endpoint dentro del origen. Se conservan clientes públicos con backend
receptor y destinos privados expresamente autorizados, sin excepciones de red por cliente.

El incremento corrige el mapeo del payload contra el esquema MariaDB y comprueba TLS real,
nombre de certificado, redirects, respuestas sin fin, cabeceras lentas y cancelación absoluta.
La cola conserva auditoría y señal ERROR para entregas terminales. La caducidad silenciosa de
una HttpSession no dispara un mensaje por sí sola; el RP mantiene sus propios plazos de sesión.
Retención, métricas y alertado del despliegue conservan su aceptación en OPS-01/OPS-04.

REC-01 corrige el tratamiento de SendMail: sus resultados negativos se interpretaban como
éxito al no lanzar excepción. Ahora aceptación, fallo temporal, rechazo permanente y validación
tienen estados explícitos. El correo sale después del commit y no mantiene bloqueos SQL.
Los OTP dejan de estar en la sesión; el reto persistido tiene HMAC ligado a propósito/id,
cinco intentos y consumo atómico. Se comprueban otra vez identidad, epoch, dirección y plazo
antes de cada handoff. El contenido pendiente está cifrado y se vacía al terminar la entrega.

El [ADR 0011](../adr/0011-notificaciones-seguras-de-identidad.md) y la [guía de notificaciones](../IDENTITY_NOTIFICATIONS.md)
delimitan la garantía al menos una vez y la carrera con SMTP: un mensaje ya aceptado no puede
retirarse, aunque el OTP haya caducado o se haya consumido antes de llegar al buzón. Eso no
permite verificarlo otra vez. El worker se configura en `identity.outbox`, separado de los
destinos OIDC. REC-03 añade recuperación de contraseña; la aceptación SMTP real sigue pendiente. REC-02 incorpora verificación del correo vigente, con propósito y versión propios.

REC-02 impide conservar la prueba al cambiar el correo o volver a una dirección anterior.
Para una dirección que no es factor, un superadmin puede cambiarla con autenticación reciente,
pero no confirmar su posesión por el usuario. REC-04 exige MFA reciente del titular o doble
aprobación administrativa cuando la dirección se utiliza como factor. El aprovisionamiento Basic no ofrece una ruta alternativa para eludir
la recencia humana. Reenvío, confirmación y cambio se serializan por usuario; los errores HTTP
no deshacen el contador de intentos. El portal permite reautenticarse, solicita y confirma por
POST y elimina su sesión local tras cambiar la dirección propia. Perfil y consumo de códigos
se construyen en helpers comunes para evitar divergencias entre vías administrativas/MFA.

El [ADR 0012](../adr/0012-verificacion-del-correo-actual.md) fija límites y permisos. El requisito
de cinco minutos se calcula desde `authenticatedAt` del grant y una sesión OP activa: un refresh
reciente o una concesión offline no lo reemplazan. No constituye WebAuthn ni el step-up por
acción de MFA-03. Verificar la dirección tampoco equivale a verificar identidad civil, ni convierte
el correo en un factor resistente al phishing. El perfil de login no exige esta prueba.

Los límites prácticos siguen visibles: JWT validado solo localmente puede seguir aceptándose hasta expirar; una caché positiva de introspección añade su ventana; `email_verified` requiere prueba real del correo actual; los contextos HTTP y rate limiting son locales a la instancia; staging/proxy, HA, BFF productivo y SDK final conservan sus tareas. Las pruebas y análisis estáticos no garantizan ausencia universal de defectos ni cierran esas aceptaciones.

La [aceptación local anterior de REC-02](PLAN_ACCION_AVANCE_REC02_2026-10-16.md) aprueba los 28 controles:
460 pruebas Java, 248 MariaDB, 49 unitarias del portal, 83 Chromium y 70 escenarios de RP/API
independientes. Basic/Config conserva 72 módulos con 48 aprobados, 8 avisos, 8 revisiones y 8
omisiones, sin fallos. Cobertura 96,082%/90,990% con umbrales 90/90. Estos resultados
identifican las fuentes de REC-02 y no acreditan el futuro despliegue ni certificación.

REC-03 completa la [recuperación de contraseña](../PASSWORD_RECOVERY.md) sobre el correo verificado.
La respuesta pública no resuelve cuentas ni revela su estado: una intención cifrada dirige el trabajo
asíncrono, con límites por cuenta y origen. El secreto viaja solo en el cuerpo de la confirmación,
con política global, historial y consumo atómico. Se revocan todos los accesos del usuario, incluso
offline, sin retirar factores, roles ni consentimiento. Una identidad ajena del navegador se conserva.

La corrección compartida de JPA recarga el reto bajo bloqueo para impedir pérdida de intentos y
consumo de una credencial cancelada durante la espera. La época registra una fecha independiente
para suprimir intenciones previas también tras cambios de contraseña temporal. Estas son garantías
de implementación y producto; no cambian los perfiles Basic/Config elegidos.

La [aceptación local anterior de REC-03](PLAN_ACCION_AVANCE_REC03_2026-10-16.md) aprueba 28 controles,
494 pruebas Java, 271 MariaDB, 85 Chromium y 70 escenarios independientes. Basic/Config conserva
72 módulos: 48 aprobados, 8 avisos, 8 revisiones y 8 omisiones; sin fallos. Cobertura 96,358% de
líneas y 90,592% de ramas, umbrales 90/90. SMTP real, aceptación ampliada de recuperación, HA y despliegue
mantienen su aceptación separada. La ejecución local de la suite oficial no constituye certificación.

REC-04 cierra rutas de edición/provisioning y de generación inicial que permitían sustituir o
retirar factores existentes. La evidencia persistida del primer OTP MFA protege también el correo
cuando el requisito procede solo de un cliente. La reposición no cambia contraseña/roles ni hereda
verificación del correo. Los respaldos no se intercambian con OTP ni recuperación de contraseña.
El AMR refleja su uso real; este factor de contingencia no se anuncia como resistente al phishing.

La aceptación local de REC-04 aprueba 28 controles, 525 pruebas Java, 297 MariaDB, 87 Chromium,
70 escenarios independientes y 72 módulos oficiales locales con 48 aprobados, 8 avisos, 8 revisiones
y 8 omisiones. Cobertura 96,484% de líneas y 90,617% de ramas, umbrales 90/90.
El [informe](PLAN_ACCION_AVANCE_REC04_2026-10-16.md) conserva evidencia, fuentes y límites. La
comprobación externa de identidad, dos operadores independientes, SMTP real, HA y el despliegue
conservan aceptación propia; no se declara certificación OpenID.

REC-05 mantiene los perfiles y capacidades OIDC. `reauthentication_required` es un error HTTP 403
de la API de identidad, separado de los errores de protocolo, sin inventar evidencia `amr`/`acr`.
La recuperación conserva contraseña/MFA y permisos en el servidor; la UI no reenvía cambios por
una respuesta perdida ni presupone rollback. Los mensajes públicos siguen sin enumerar cuentas.

La aceptación local de REC-05 verifica 28 controles, 526 pruebas Java, 297 MariaDB y 95 Chromium
estándar, más dos flujos positivos reales con contexto anidado y marca personalizada. Conserva
70 escenarios independientes y 72 módulos oficiales locales: 48 aprobados, 8 avisos, 8 revisiones
y 8 omisiones, sin fallos. Cobertura 96,486% de líneas y 90,617% de ramas, umbrales 90/90.
SMTP real, proxy/staging, forja CI, HA y las siguientes fases conservan sus aceptaciones; estas
pruebas de UX no constituyen certificación de accesibilidad ni certificación OpenID.


MFA-01 conserva Basic/Config y las ampliaciones OPAQUE/JWT. Alinea Jackson y sus anotaciones,
rechaza JSON incompleto sin excepción nula y centraliza los métodos de factor aceptados.
No emite AMR WebAuthn, hwk/swk, biometría o ACR por disponer de un motor criptográfico.
Los hallazgos externos de reutilización SSO y prompt=none con usuarios MFA quedan incorporados
al contrato de MFA-02 y requieren sus propias pruebas; esta batería oficial usa usuarios sin MFA.

La aceptación histórica de MFA-01 verifica 28 controles, 561 pruebas Java, 297 MariaDB,
95 Chromium, 70 escenarios independientes y 72 módulos oficiales locales: 48 aprobados,
8 avisos, 8 revisiones y 8 omisiones, sin fallos. Cobertura 96,554% de líneas y 90,605%
de ramas, umbrales 90/90. Los resultados de REC-05 y anteriores se conservan como históricos.
La ejecución de workflows de forja añadidos desde entonces no se ha auditado en este incremento;
BAS-03/G1 mantienen su estado registrado. SMTP real, staging/proxy, HA, autenticadores físicos
y las fases restantes conservan aceptación propia. No se afirma certificación OpenID o FIDO.


MFA-02 completa la integración de passkeys sin cambiar el perfil Basic/Config. La prueba real
identifica método, credencial, UV, política y transacción; UP es obligatorio por contrato. SSO
reutiliza únicamente evidencia vigente y `max_age=0` sigue exigiendo autenticación nueva. Un
refresh conserva el instante original. La recuperación WebAuthn solo permite re-enrolar con UV;
no rebaja MFA a un respaldo ni concede una sesión de aplicación antes de un nuevo login fuerte.

La [aceptación local de MFA-02](PLAN_ACCION_AVANCE_MFA02_2026-10-18.md) verifica por fases 29 controles,
683 pruebas Java, 346 MariaDB, 95 Chromium estándar y seis escenarios WebAuthn HTTPS.
Conserva 70 escenarios independientes y 72 módulos oficiales locales (48 aprobados, 8 avisos,
8 revisiones y 8 omisiones). Cobertura 96.628% líneas / 90.429% ramas, con umbrales 90/90.
El flujo se activa con configuración explícita de RP/origen; el portal delega la ceremonia al issuer.
La gestión con UV no equivale todavía al step-up ligado a parámetros de una acción de MFA-03.
Se usa un autenticador virtual CTAP2; hardware, plataformas, PIN/biometría reales y certificación
no se infieren de esa prueba. Las aceptaciones operativas y las fases restantes mantienen su tarea.
