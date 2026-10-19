# Revisión de OpenID Connect — 7 de octubre de 2026

> Informe histórico previo a las correcciones. La implementación y configuración posteriores se describen en [OIDC_CONFIGURATION.md](../OIDC_CONFIGURATION.md); las comprobaciones corregidas están integradas en la suite habitual. Los resultados de este informe conservan el estado observado el 7 de octubre.

## Dictamen y alcance

Auth Server tiene un flujo de identidad operativo y varias defensas bien implementadas, pero su conformidad OIDC es parcial. El flujo básico está cubierto por pruebas locales; hay peticiones de clientes externos que producen respuestas incompatibles. No procede asignar un porcentaje global: los requisitos obligatorios, las opciones y las extensiones tienen pesos diferentes.

Se revisó el árbol de trabajo actual, incluidos sus cambios locales. Se inspeccionaron también los puntos de integración de `auth-rs-lib` y `e3-front`. No se modificó código de producción ni se accedió a una cuenta o base de datos real. Las pruebas usaron H2 desechable y correo simulado.

- Suite existente: `mvnw.cmd -B -ntp test`, **73 pruebas, 0 fallos, 0 errores**.
- Comprobaciones adicionales: **12 casos seleccionados por carencias observadas, 12 fallos de aserción, 0 errores de ejecución**. Son pruebas diagnósticas; el resultado no significa que el servidor falle todo OIDC.
- Evidencia: [resultados JSON](C:/Dev/Proyectos/Release/auth-server/docs/audit/oidc-conformance-results.json) y [fuente de las comprobaciones](C:/Dev/Proyectos/Release/auth-server/docs/audit/OidcConformanceProbe.java).
- No se ejecutó la suite oficial ni se verificaron TLS, proxy, sesiones distribuidas o comportamiento de un despliegue. La [OpenID Foundation ofrece pruebas de conformidad](https://openid.net/certification/) que deben ser la siguiente validación del perfil elegido.

## Coincidencias y decisiones válidas

| Área | Estado observado | Valoración |
| --- | --- | --- |
| Descubrimiento | Metadata JSON con issuer y endpoints, subject público, code, grants y PKCE | Buena base, con la discrepancia de `request_uri` detallada más abajo |
| Authorization Code | Redirección con code y state; código aleatorio, digest, caducidad de dos minutos y consumo protegido con bloqueo | Mantener |
| Redirecciones | Comparación exacta con registros del cliente y validación de esquemas | Buena defensa contra destinos arbitrarios |
| PKCE | S256, formato de challenge/verifier, comparación; obligatorio para clientes públicos | Mantener; recomendarlo también por defecto en los confidenciales |
| ID token | JWT firmado, `iss`, UUID en `sub`, `aud=client_id`, `iat`, `exp`, nonce solicitado y `at_hash` | Correcta separación de identidad y recurso; falta evidencia temporal de autenticación |
| JWKS | Publica claves públicas y `kid`; RSA y EC; clave activa publicada y privadas cifradas | Buena integración, con selección global de algoritmo |
| UserInfo GET | Bearer de acceso, scope openid, sub y atributos condicionados a profile/email | Funciona; falta POST y conviene definir un contrato de claims propio |
| Clientes | Públicos sin secreto; confidenciales con Basic o secreto en formulario | Métodos implementados, aunque sin selección de método por cliente |
| Refresh | Rotación, cliente vinculado, expiración absoluta y detección de reutilización | Buena defensa; el parámetro scope no se procesa |
| Revocación | Autentica al cliente incluso con token desconocido, limita al propietario y admite hints como orientación | Buena integración |
| Introspección | Access tokens activos; confidenciales autorizados; aislamiento de audiencia y roles por aplicación | Buena integración para APIs |

Evidencia principal: [AuthorizationService](C:/Dev/Proyectos/Release/auth-server/src/main/java/es/construk/authserver/service/AuthorizationService.java:38), [TokenService](C:/Dev/Proyectos/Release/auth-server/src/main/java/es/construk/authserver/service/TokenService.java:40), [JwtService](C:/Dev/Proyectos/Release/auth-server/src/main/java/es/construk/authserver/service/JwtService.java:42), [IntrospectionService](C:/Dev/Proyectos/Release/auth-server/src/main/java/es/construk/authserver/service/IntrospectionService.java:23) y [RevokeService](C:/Dev/Proyectos/Release/auth-server/src/main/java/es/construk/authserver/service/RevokeService.java:23).

Los access tokens opacos son compatibles: OIDC utiliza JWT para el ID token, sin imponerlo al access token. Limitarse a Code es válido; no es necesario añadir implicit/hybrid para completar este perfil. [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html).

La rotación de refresh tokens se alinea con las defensas para clientes públicos de [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.2.2). Introspección y revocación pertenecen a OAuth: [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html) y [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html).

## Incompatibilidades comprobadas

Core exige GET/POST en autorización y UserInfo, soporte de prompt incluyendo login, max_age y auth_time cuando corresponde. Si request/request_uri no se implementan, requieren errores explícitos. [OIDC Core, §§3.1.2, 5.3, 6 y 15.1](https://openid.net/specs/openid-connect-core-1_0.html).

| Prioridad | Problema | Resultado reproducido | Localización |
| --- | --- | --- | --- |
| Alta | `max_age` no se lee | Con sesión y consentimiento, `max_age=0` devuelve code directamente | AuthController:57; AuthorizeRequest:15 |
| Alta | No se conserva/retorna `auth_time` | Petición con `max_age=3600`: ID token sin auth_time | TokenService:97; SecurityUser:10 |
| Alta | Request Objects se ignoran | Peticiones con `request` o `request_uri` devuelven code usando los parámetros exteriores | AuthController:58 |
| Media | `prompt=login` y combinaciones no se admiten | login retorna `invalid_request`; validador acepta únicamente none o consent como valor único | AuthorizationService:71 |
| Media | Autorización solo tiene GET | POST autenticado, incluso añadiendo CSRF, retorna 405 | AuthController:57 |
| Media | UserInfo solo tiene GET | POST con access token válido retorna 405 | UserInfoController:15 |
| Media | Metadata de Request URI incoherente | No existe `request_uri_parameter_supported=false` | DiscoveryService:16; OpenIdConfigurationResponse:16 |
| Media | Refresh ignora scope y no comunica el efectivo | `scope=openid` conserva profile/email/offline_access sin scope en la respuesta; un scope no concedido retorna 200 | AuthController:176; TokenService:189 |
| Media | Errores MVC no adaptados al protocolo | `/token` sin code retorna 400 sin campo JSON `error` | OAuthExceptionHandler:12 |
| Media | Logout anunciado con contrato limitado | Petición válida con solo id_token_hint retorna 400 por faltar client_id/redirect | LogoutController:25 |

Las prioridades combinan interoperabilidad y garantías de seguridad; no son una clasificación CVSS ni demuestran una explotación.

**Discovery:** omitir `request_uri_parameter_supported` tiene valor efectivo **true**. La omisión actual anuncia una capacidad ausente. Publicar false hasta implementarla; generar metadata a partir de las capacidades realmente habilitadas. La ausencia de `claims_parameter_supported` y `request_parameter_supported`, en cambio, equivale a false. [OIDC Discovery §3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata).

**Refresh:** validar el scope solicitado y rechazar valores no concedidos. Recomiendo admitir reducción de permisos. Si la política decide conceder un scope diferente del solicitado, debe comunicarlo en la respuesta; hoy no lo hace. Conservar por separado los scopes de la concesión/refresh: reducir un access token no debe alterar inadvertidamente la autorización original del refresh. La tabla Token actual utiliza un único campo scopes para ambos. [RFC 6749 §§3.3, 5.1, 5.2 y 6](https://www.rfc-editor.org/rfc/rfc6749.html#section-6).

**Logout:** client_id y post_logout_redirect_uri son opcionales. Validar id_token_hint, asociarlo al cliente y sesión, y permitir cierre sin redirección; conservar confirmación y CSRF para la acción del usuario. [RP-Initiated Logout §§2–4](https://openid.net/specs/openid-connect-rpinitiated-1_0.html). La confirmación actual es una buena defensa. Cerrar la sesión del proveedor no revoca automáticamente los tokens ni cierra sesiones de otras aplicaciones en este código.

**POST /authorize:** añadir el mapping no basta. La cadena web exige CSRF y el request cache solo guarda GET. El flujo externo POST debe convertirse en una transacción de autorización validada que sobreviva al login; mantener CSRF en login, consentimiento, MFA y cambios de cuenta. Ver [SecurityConfig](C:/Dev/Proyectos/Release/auth-server/src/main/java/es/construk/authserver/config/SecurityConfig.java:183) y [AuthorizeOnlyRequestCache](C:/Dev/Proyectos/Release/auth-server/src/main/java/es/construk/authserver/web/AuthorizeOnlyRequestCache.java:9).

**Autenticación reciente:** la caducidad de la contraseña existente en el producto no representa max_age. El timestamp debe registrar el evento de autenticación efectivo y conservarse en sesión, autorización y tokens; un refresh no constituye una autenticación nueva. Al añadirlo, preservar el instante original en los ID tokens renovados. [OIDC Core §§2, 3.1.2.1 y 12.2](https://openid.net/specs/openid-connect-core-1_0.html).

## Capacidades parciales y opciones de ampliación

- **Consentimiento offline:** se registra y se solicita por scopes, incluyendo offline_access, pero el refresh se decide simplemente por presencia de ese scope. Formalizar cuándo se exige consentimiento nuevo y cuándo una autorización previa permite reutilizarlo; registrar propósito, fecha y política. Core condiciona offline_access a consentimiento u otras condiciones admitidas. No todo consentimiento previo basta y no siempre es obligatorio mostrarlo de nuevo. [OIDC Core §11](https://openid.net/specs/openid-connect-core-1_0.html#OfflineAccess).
- **Claims:** profile ofrece name/preferred_username; email ofrece email y false en email_verified. Ese false concuerda con la ausencia de verificación persistida. No sustituirlo por true por haber enviado un correo. Faltan un registro de claims, mapeos y consentimiento configurable.
- **MFA:** la política funciona como paso del login, pero los tokens no describen factores ni nivel conseguido. Añadir evidencia real para amr/acr y políticas de autenticación reforzada; no atribuir un nivel superior por tener un booleano requireMfa.
- **Idioma, display y acr_values:** el controlador no los procesa. Su tolerancia actual sin errores cubre el mínimo de varios parámetros, pero no ofrece personalización efectiva. No contabilizar toda ausencia de UI como incumplimiento obligatorio.
- **Algoritmos:** firma con una sola clave activa global, aunque discovery lista seis algoritmos. Falta una preferencia por cliente y selección de clave coherente. No anunciar negociación por cliente hasta implementarla; conservar una ruta RS256 interoperable.
- **Audiencias:** ahora se permite una audiencia de recurso por cliente. Es una restricción del producto. Para un cliente que consuma varias APIs, usar indicadores resource autorizados y emitir tokens acotados al destino solicitado. El aud del ID token debe seguir identificando al cliente. [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html). El filtro actual rechaza todos los parámetros repetidos y necesitaría distinguir los que la extensión permite repetir.
- **Clientes sin usuario:** client_credentials no está implementado ni anunciado. Añadirlo solo para servicios que lo necesiten, con permisos propios; no emitir un ID token ficticio de usuario.
- **Privacidad y sesión:** subject público basado en UUID es una opción válida; pairwise, sid, notificaciones de logout, registro dinámico y claims individuales serían ampliaciones según necesidades. No todos son requisitos del perfil actual.
- **Protección adicional:** PAR y DPoP son posibles mejoras para aplicaciones sensibles, después de corregir el núcleo. [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126.html) y [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html).

## Extensiones útiles que conservaría

| Extensión propia | Integración actual y mejora recomendada |
| --- | --- |
| Roles, permisos y políticas por endpoint | Mantener como autorización de APIs. Hay aislamiento por aplicación y denegación sin regla; definir un contrato versionado y permisos delegados por cliente |
| Biblioteca auth-rs-lib | Mantener como adaptador opcional para políticas dinámicas. Tiene TTL, timeouts y denegación tras cache vencida; el consumidor sigue configurando bearer y audiencia |
| Administración por aplicación | Mantener el control de ámbito, la audiencia administrativa y la auditoría |
| Provisión de usuarios | Mantener como API aparte; reemplazar el cliente hardcodeado datisa-loader por una autorización administrativa configurable |
| MFA, bloqueo e historial de contraseña | Mantener mecanismos configurables; conectar la evidencia del login al contexto comunicado al cliente |
| Cifrado de privadas y digests de credenciales | Mantener durante cualquier migración del motor del protocolo |
| Sesiones y revocación administrativa | Mantener, añadiendo alcance explícito por dispositivo/concesión y eventos de revocación |
| Portal y formularios propios | Mantener como interfaz de autenticación y administración; desacoplar prefijo de URL y personalización visual |

La biblioteca se verificó mediante inspección actual de [EndpointPolicyClient](C:/Dev/Proyectos/Release/auth-rs-lib/src/main/java/es/construk/auth/rs/EndpointPolicyClient.java:71), [DynamicAuthConfigurer](C:/Dev/Proyectos/Release/auth-rs-lib/src/main/java/es/construk/auth/rs/DynamicAuthConfigurer.java:20) y su README; no se ejecutó su suite en esta revisión. El ámbito de provisión está en [ProvisioningAccessService](C:/Dev/Proyectos/Release/auth-server/src/main/java/es/construk/authserver/service/ProvisioningAccessService.java:15).

UserInfo expone roles, authorities, client_id y audiencia del recurso junto a identidad. Los clientes propios consumen esos datos; cambiarlo requiere una migración. Definir scopes/claims propios para roles y devolverlos solo cuando la política permita su exposición; el nombre authorities actualmente traslada convenciones internas de Spring al contrato público.

## Qué sobra o conviene desacoplar

1. **Implementación duplicada de UserInfo.** [UserInfoService](C:/Dev/Proyectos/Release/auth-server/src/main/java/es/construk/authserver/service/UserInfoService.java:16) no tiene consumidores en src/main. La ruta efectiva devuelve atributos del introspector. Centralizar un proveedor de claims para evitar divergencias de scope, privacidad y verificación.
2. **Acoplamientos a aplicaciones concretas.** Hay referencias GLOBAL y datisa-loader, audiencias y nombres de rol convencionales, y `/auth-server` en recursos. Mantener la semántica administrativa, pero mover identificadores, plantillas y permisos de provisión a configuración/modelos.
3. **Controles de sesión dispersos.** PreAuthContext representa una sola transacción por sesión; otra solicitud sustituye la anterior. Introducir identificadores de transacción para soportar pestañas concurrentes sin mezclar o perder consentimientos/MFA.
4. **Revocación demasiado amplia para algunos usos.** Reutilizar o revocar un refresh revoca todos los tokens de usuario+cliente. Es conservador, pero desconecta otros dispositivos. Modelar familias de tokens y concesiones para elegir el alcance según el evento.
5. **Persistencia completa del ID token.** Token guarda el JWT. Revisar si es necesario conservarlo completo o si basta evidencia de emisión; fijar retención. No retirar ese campo sin estudiar los consumidores y la migración.
6. **Metadata y listas de capacidades fijas.** Derivar algoritmos, scopes y opciones de configuración efectiva. Añadir claims_supported y flags explícitos cuando mejoren la integración.

No eliminaría funciones por estar fuera de OIDC. El coste innecesario está en la duplicación, los contratos internos expuestos y los supuestos rígidos del producto.

## Diseño recomendado para flexibilidad y robustez

Separar tres responsabilidades, con contratos claros:

1. **Motor de protocolo:** parámetros, endpoints, respuestas, binding de cliente/redirect/PKCE, emisión y validación de tokens y metadata.
2. **Identidad y políticas:** usuarios, factores, riesgo, evidencia de autenticación, consentimiento, duración y revocación por concesión.
3. **Producto y administración:** aplicaciones, permisos de APIs, provisión, auditoría, portales y marca visual.

Preferiría evaluar el motor de Authorization Server de Spring Security, conservando las políticas propias mediante adaptadores y puntos de extensión. La documentación oficial contempla repositorios, servicio de autorizaciones, consentimientos, generadores, endpoints y UserInfo personalizables. [Modelo de configuración](https://docs.spring.io/spring-security/reference/servlet/oauth2/authorization-server/configuration-model.html) y [endpoints y extensiones](https://docs.spring.io/spring-security/reference/servlet/oauth2/authorization-server/protocol-endpoints.html). Es una recomendación de arquitectura, no una garantía automática de conformidad ni una migración realizada.

La versión y el contrato concretos deben ajustarse al BOM del proyecto. Adaptar las tablas existentes, el almacenamiento con digests, cifrado de claves y políticas MFA antes de sustituir los endpoints. La autenticación que recibe el motor debe representar todos los factores exigidos, para que no emita códigos tras solo contraseña cuando falta MFA.

Si se mantiene el motor propio, extraer componentes comprobables: parser/validador de protocolo, AuthenticationEvidence, ClientPolicy, ClaimsProvider, ConsentPolicy, TokenFamily y KeySelector. Personalizar claims, factores, consentimientos, TTL, marca y recursos con una política por cliente sobre un mínimo de seguridad común; impedir que una opción local suprima garantías de PKCE, redirect o binding.

El cliente actual de [e3-front](C:/Dev/Proyectos/Release/e3-front/shared/data-access/src/lib/auth/auth.service.ts:239) construye URLs conocidas, usa GET para autorización/UserInfo y manda client_id+redirect al logout. Ese contrato evita utilizar los formatos problemáticos. [Su validador](C:/Dev/Proyectos/Release/e3-front/shared/data-access/src/lib/auth/id-token-validation.ts:5) comprueba firma, issuer, audiencia, nonce y at_hash: es una integración útil, pero asumir siempre ID token/at_hash en refresh y rutas fijas reduce su portabilidad. Inspección de código, sin pruebas nuevas del frontend.

## Orden de adaptación y aceptación

1. Corregir max_age/auth_time, prompt, POST, errores JSON y rechazo explícito de Request Objects no implementados. Ajustar discovery a capacidades reales.
2. Completar refresh scope y logout. Añadir pruebas de conservación de autenticación original, combinaciones de prompt y consentimiento offline según política documentada.
3. Definir y versionar las extensiones: claims/roles, recursos, factores, sesiones y permisos de administración/provisión. Mantener aliases temporales para los consumidores existentes.
4. Resolver concurrencia de transacciones de login, familias de tokens, selección de algoritmo por cliente y límites/sesiones compartidos si habrá varias instancias. La defensa actual por IP es local a instancia.
5. Ejecutar la suite oficial del perfil objetivo y al menos un cliente independiente, además de las suites propias. Verificar el despliegue público y sus proxies por separado.

La aceptación mínima sería convertir los doce diagnósticos en resultados correctos, mantener la suite de seguridad verde y demostrar el mismo flujo con un cliente ajeno a e3-front. Superar esos doce casos por sí solo todavía no certifica conformidad completa.

## Repetir las comprobaciones locales

Desde `C:\Dev\Proyectos\Release\auth-server`, copiar temporalmente la clase diagnóstica al paquete de pruebas, ejecutar el selector explícito y retirar únicamente esa copia. La clase está fuera de src/test para no incorporar deliberadamente fallos conocidos a la suite habitual:

```powershell
$probeDestination = 'C:\Dev\Proyectos\Release\auth-server\src\test\java\es\construk\authserver\OidcConformanceProbe.java'
if (Test-Path -LiteralPath $probeDestination) { throw 'La copia de pruebas ya existe' }
Copy-Item -LiteralPath 'C:\Dev\Proyectos\Release\auth-server\docs\audit\OidcConformanceProbe.java' -Destination $probeDestination
try {
    .\mvnw.cmd -B -ntp '-Dtest=OidcConformanceProbe#oidc*' `
        '-Daudit.jdbc.url=jdbc:h2:mem:oidc-probe;MODE=MariaDB;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE' `
        '-Daudit.jdbc.driver=org.h2.Driver' '-Daudit.jdbc.username=sa' `
        '-Daudit.jdbc.password=' '-Daudit.jdbc.ddl=create-drop' test
} finally {
    Remove-Item -LiteralPath $probeDestination
}
```

Los informes completos de la ejecución realizada quedan en target/surefire-reports y target/oidc-probe.log. El JSON guardado contiene únicamente nombres y mensajes de aserción, sin tokens ni credenciales de prueba.
