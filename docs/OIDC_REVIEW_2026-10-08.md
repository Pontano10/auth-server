# Revisión de OpenID Connect — 8 de octubre de 2026

> Informe histórico previo a las correcciones y al uso de portal-admin. El estado vigente se describe en [la revisión actualizada](OIDC_REVIEW_2026-10-08_UPDATED.md).

## Dictamen

El proyecto ha mejorado de forma comprobable respecto a la revisión del 7 de octubre. Implementa un proveedor OIDC con Authorization Code, PKCE S256 y clientes preconfigurados. Los doce casos que fallaron entonces están corregidos y tienen regresiones verdes. Sin embargo, una segunda revisión independiente reproduce cuatro diferencias de protocolo en el servidor y dos límites de interoperabilidad en el cliente Angular. Por tanto, todavía no debe presentarse como completamente conforme ni certificado.

No asigno un porcentaje: pasar pruebas de escenarios seleccionados no mide todos los requisitos del estándar. Tampoco sería correcto descontar funciones opcionales como si fueran fallos obligatorios. El perfil relevante aquí es Code Flow con registro administrativo de clientes; tener Discovery no convierte al servidor en un proveedor con registro dinámico.

## Evidencia y alcance

Se revisó el árbol de trabajo actual, incluidos sus cambios locales, y la integración en `e3-front` y `auth-rs-lib`. Esta revisión añade informe y pruebas diagnósticas; no modifica la implementación de producción.

| Comprobación ejecutada en esta revisión | Resultado |
| --- | --- |
| `mvnw.cmd -B -ntp verify` | 235 pruebas, 0 fallos/errores/omitidas; compilación y empaquetado correctos |
| JaCoCo | 94,359 % de líneas y 90,676 % de ramas; se mantiene el mínimo del 90 % en ambas |
| Vitest de `shared/data-access` | 31 pruebas, 0 fallos |
| Nuevas pruebas independientes del servidor | 6 escenarios: 2 correctos y 4 fallos de aserción; 0 errores de ejecución |
| Nuevas pruebas del cliente con ID tokens realmente firmados | 2 escenarios, ambos reproducen un límite; las firmas se validan con un JWKS local de prueba |

Los diagnósticos se mantienen fuera de `src/test` y de la suite normal de Angular: sus fallos documentan problemas pendientes, no sustituyen las regresiones verdes. Se ejecutaron con H2 y correo simulado; no se usó una base de datos real ni un proveedor externo.

Fuentes reproducibles: [servidor](C:/Dev/Proyectos/Release/auth-server/docs/audit/OidcSecondReviewProbe.java), [cliente](C:/Dev/Proyectos/Release/auth-server/docs/audit/oidc-refresh-review.spec.ts) y [resultados](C:/Dev/Proyectos/Release/auth-server/docs/audit/oidc-second-review-results.json). Los logs/XML detallados de esta ejecución están en `target/oidc-review-verify.log`, `target/oidc-second-review-reports`, `target/oidc-review-front-baseline.json` y `target/oidc-second-review-front.json`; `target` es temporal.

Las 89 pruebas en MariaDB, las 7 de Chromium, la compilación TypeScript y el análisis estático pertenecen a la comprobación de la actualización anterior del mismo día, documentada en [oidc-corrections-results.json](C:/Dev/Proyectos/Release/auth-server/docs/audit/oidc-corrections-results.json). No se han repetido en esta revisión. No se ha ejecutado la [suite oficial de conformidad](https://openid.net/certification/) ni verificado un despliegue público, TLS/proxy o un cliente externo completo.

## Qué cambió respecto a la revisión anterior

| Antes | Ahora | Valoración |
| --- | --- | --- |
| POST `/authorize` no admitido | Form POST admitido y continuación de login reconstruida | Corregido |
| POST `/userinfo` no admitido | GET y POST usan el mismo camino bearer | Corregido |
| `prompt=login` rechazado | Fuerza autenticación y puede reanudar el flujo | Corregido |
| `max_age=0` ignorado | Fuerza reautenticación; también se aplica una antigüedad positiva | Corregido |
| `auth_time` ausente al pedir `max_age` | Evidencia del login copiada al código y al ID token; se conserva en refresh | Corregido |
| `scope` de refresh ignorado o mal informado | Reducción validada y respuesta con scope efectivo | Corregido |
| Refresh aceptaba scopes no concedidos | `invalid_scope`; se preserva la concesión original para futuras reducciones | Corregido |
| Logout exigía cliente y redirect | Permite hint sin esos parámetros y cierre sin redirect | Corregido |
| Discovery no desactivaba Request URI | `request_uri_parameter_supported=false` | Corregido |
| `request_uri` ignorado | `request_uri_not_supported`, sin descargar su URL | Corregido |
| `request` ignorado | `request_not_supported` | Corregido |
| Token request sin `code` no producía error OAuth adecuado | JSON `invalid_request` | Corregido; queda otro caso sin `grant_type` |

La batería anterior cubre esos doce escenarios dentro de `OidcComplianceTest`. Sus 53 ejecuciones incluyen 30 pruebas heredadas de `SecurityFlowTest`; no son 53 requisitos independientes de OIDC.

## Coincidencias con OIDC y OAuth

| Área | Implementación comprobada | Resultado |
| --- | --- | --- |
| Flujo | `response_type=code`, canje de código, refresh; `openid` requerido | Perfil Code Flow operativo |
| Redirecciones y binding | Cliente registrado, URI exacta, código ligado a usuario/cliente/redirect, PKCE S256 | Buena integración; no se devuelve un error a una URI no confiable |
| Identidad | ID token firmado, `iss`, `sub`, `aud=client_id`, `iat`, `exp`, `nonce` y `at_hash` | Correcto en el flujo de emisión revisado |
| Evidencia | `auth_time` real y `amr` de factores completados | Mejor separación entre autenticación y fecha de contraseña |
| Usuario | `sub` común a ID token y UserInfo; profile/email según scopes | Integrado; `email_verified=false` evita inventar una verificación |
| Interacción | `none`, `login`, `consent`, `select_account`, `max_age` | Operativos; `select_account` fuerza login para poder introducir otra cuenta, sin selector multicuenta específico |
| Discovery/JWKS | Metadata estándar y claves públicas; soporte RSA/EC; capacidades Request Object y claims request desactivadas | Buena base; conviene declarar explícitamente el único response mode implementado |
| Bearer | UserInfo sin bearer válido devuelve 401 con challenge `invalid_token` | Confirmado por prueba nueva |
| Refresh | Rotación, detección de reutilización, bloqueo por familia, expiración absoluta, scope efectivo | Defensa útil adicional al intercambio OIDC |
| Gestión de token | Revocación e introspección autenticadas; ID token y refresh no sirven como bearer | Integración OAuth separada de identidad |
| Logout | Confirmación con CSRF, hint validado y redirect registrado | RP-Initiated Logout implementado con política propia para hints expirados |
| Cliente Angular | PKCE, state, nonce inicial, firma/issuer/audiencia/caducidad; compara el `sub` de UserInfo | Buena base, con los dos casos de refresh descritos abajo |

La referencia de identidad es [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html), mientras que canje y errores se apoyan también en [OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749.html). Los tokens JWT de acceso usan el tipo `at+jwt` y los claims principales del [perfil RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html); eso no convierte al access token en un ID token.

## Diferencias pendientes reproducidas

Las cuatro siguientes afectan al servidor. Son P2: deben resolverse antes de declarar compatibilidad completa con el perfil, aunque las pruebas no demuestran una toma de cuenta o elevación de privilegios.

| ID | Petición y resultado actual | Resultado esperado y efecto | Código |
| --- | --- | --- | --- |
| S1 | `/token` sin `grant_type` devuelve `unsupported_grant_type` | `invalid_request`: falta un parámetro requerido, no se ha solicitado un grant desconocido. Error OAuth incorrecto | `AuthController.java:299` |
| S2 | `/authorize` sin `response_type`, con cliente/redirect válidos y state, devuelve 400 JSON local | Devolver el error y state al redirect previamente validado. El RP no recibe el callback y puede quedarse esperando | `AuthController.java:114`, `OAuthExceptionHandler.java:20` |
| S3 | `/authorize?response_mode=unsupported-mode` devuelve 302 con código | Rechazar un modo no soportado con 400, sin parámetros de error OAuth ni código. Hoy también se ignoran `fragment` y `form_post` y se responde siempre en query | `AuthController.java:112`, `AuthorizeRequests.java:12`, `OAuthUris.java:33` |
| S4 | Un ID token emitido por este servidor para otro usuario del mismo cliente, enviado como `id_token_hint` con `prompt=none`, se ignora y se autoriza al usuario actual | Respetar la identidad indicada o devolver un error; el diagnóstico espera `login_required`. El hint opcional tiene semántica de selección de identidad que el servidor no procesa | `AuthController.java:113`, `AuthorizeRequest.java:16` |

S1 se contrasta con [RFC 6749 §5.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.2). S2/S3 con [OIDC Core §3.1.2.6](https://openid.net/specs/openid-connect-core-1_0.html#AuthError); S4 con [§3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest). El manejo de `id_token_hint` en `/logout` sí existe; no equivale a implementarlo en `/authorize`.

La prueba S2 usa una URI confiable. Su corrección debe conservar el rechazo local cuando cliente o redirect no puedan validarse. Los parámetros duplicados se rechazan en un filtro previo y ciertos errores de tipo usan el mismo handler general; también deben pasar por una política de error coherente, sin abrir redirecciones.

Las dos siguientes corresponden a `e3-front`, no a la emisión del servidor:

| ID | Resultado reproducido | Causa e implicación |
| --- | --- | --- |
| C1 — P2 | Login correcto → refresh sin ID token nuevo correcto en memoria → recarga del servicio: access token pasa a null | Se guarda el ID token anterior junto al access token nuevo. Al restaurar, se verifica su `at_hash` contra el token nuevo y falla. También debe contemplarse la caducidad del ID token anterior. `auth.service.ts:387,406` |
| C2 — P2 | Un nuevo ID token de refresh firmado, con sujeto/issuer/audiencia correctos pero `nonce` diferente, se acepta | Refresh solo pasa el sujeto esperado al validador; no compara el nonce con la autenticación original. `auth.service.ts:395`, `id-token-validation.ts:21` |

Se probaron ambos con firmas RS256 y validación real, no con un mock que aceptara cualquier token. El servidor propio devuelve un ID token nuevo sin nonce durante refresh, por lo que esos casos pueden quedar ocultos al probar únicamente servidor y portal juntos. El comportamiento de refresh se compara con [OIDC Core §12.2](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse). C2 describe una validación adicional del RP ante una respuesta inconsistente de otro OP; no significa que el servidor propio emita ese nonce incorrecto.

## Limitaciones válidas del perfil y funciones opcionales

| Función | Estado | Interpretación |
| --- | --- | --- |
| Implicit e Hybrid | No implementados; Discovery anuncia solo code | Elección válida para clientes preconfigurados; no es un proveedor dinámico de todas las modalidades. Code + PKCE encaja con las recomendaciones actuales de seguridad OAuth |
| Registro dinámico | Administración propia de clientes | No es Dynamic Client Registration. Puede conservarse para un ecosistema controlado |
| `request`, `request_uri`, `claims` | Capacidades false; los dos primeros producen errores explícitos | Ausencias opcionales del perfil actual, no errores por sí mismas |
| `display`, `ui_locales`, `claims_locales`, `acr_values` | Aceptados sin cambiar interfaz ni seleccionar un nivel ACR | La prueba nueva confirma tolerancia; cumple el mínimo de no provocar errores de Core §15.1. No equivale a traducciones o garantía del ACR solicitado |
| `login_hint` | Ignorado | Personalización/interoperabilidad pendiente, sin promesa de esa capacidad |
| Firma por cliente, JWE y UserInfo firmado | Firma global; no negociación de algoritmo por cliente ni cifrado/JSON firmado de UserInfo | Ampliaciones opcionales; no se anuncian las funciones ausentes |
| Subject pairwise | Solo public | Perfil válido; pairwise sería una ampliación de privacidad |
| Audiencia de recurso | `resource` registrado y un recurso por token; también admite códigos internos de audiencia | Extensión propia restringida; no debe venderse como soporte completo de RFC 8707. No admite resource repetido ni selección nueva en refresh |
| Logout distribuido | RP-Initiated Logout, sin front/back channel ni seguimiento `sid` | Cerrar sesión del OP no cierra automáticamente todas las sesiones locales de los RPs ni revoca todo JWT emitido |
| PAR, JAR, DPoP, mTLS, `private_key_jwt` | No implementados | Extensiones para elegir según necesidades; no requisitos generales de este perfil |
| `client_credentials` | No implementado | Grant OAuth para máquinas, no requisito OIDC de login humano. El Basic de provisioning no lo sustituye |
| Clientes nativos | URI privada con esquema basado en dominio y loopback admitidos; matching exacto | Soporte parcial: el puerto variable de loopback de RFC 8252 necesita tratamiento específico si se pretende cubrir ese perfil |
| Introspección | Endpoint HTTP solo de access tokens y clientes confidenciales autorizados; ignora el hint | Perfil restringido de consumo por resource servers; no proporciona inspección pública de refresh. No confundir el servicio interno genérico con el endpoint RFC 7662 |

Core §15.1 se consultó para evitar convertir la falta de interfaz traducida o negociación ACR en un falso incumplimiento obligatorio. La ausencia de `response_modes_supported` tampoco permite inferir aquí automáticamente un proveedor dinámico que anuncie fragment: el default de [Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata) se refiere a proveedores dinámicos. Conviene publicar `["query"]` y rechazar el resto.

Referencias para las ampliaciones: [OAuth Security BCP](https://www.rfc-editor.org/rfc/rfc9700.html), [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3), [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707), [introspección](https://www.rfc-editor.org/rfc/rfc7662.html), [revocación](https://www.rfc-editor.org/rfc/rfc7009.html), [RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html), [front channel](https://openid.net/specs/openid-connect-frontchannel-1_0.html) y [back channel](https://openid.net/specs/openid-connect-backchannel-1_0.html). No se solicita implantar todas a la vez.

## Ampliaciones propias: qué conservar

| Ampliación | Estado e integración | Recomendación |
| --- | --- | --- |
| Access token opaco o JWT | Política cliente → aplicación → global; INHERIT; cambio aplicado a emisiones siguientes, también refresh | Conservar. Es compatible con el contrato de identidad; el ID token sigue siendo JWT y el refresh opaco |
| Roles y permisos de aplicaciones | Claim versionado `urn:construk:auth:authorization:v1`; roles restringidos a la app del recurso; aliases en UserInfo/introspección | Conservar como autorización propia. Definir contrato y exposición por scopes/cliente; no atribuir semántica OIDC a roles de negocio |
| Administración de usuarios/apps/clients | API propia y audiencia administrativa | Conservar fuera de los endpoints de protocolo |
| Portal de permisos | `PermissionsService` consulta `/admin/me`; los guards no dependen de roles dentro del ID token | Buena separación actual. No hay evidencia de una rotura del portal por la retirada de roles del ID token |
| MFA por correo/coordenadas | Gates anteriores al código, evidencia amr y estado por transacción | Conservar. Una futura política ACR debe describir la garantía real de cada combinación |
| Política de contraseña, bloqueo e historial | Se aplica durante login y al emitir/renovar credenciales | Extensión de seguridad válida, independiente de OIDC |
| Rotación y revocación de familia | Cada concesión nueva tiene una familia; la raíz serializa rotaciones | Conservar. El mantenimiento de datos debe retener la raíz hasta la expiración absoluta del refresh |
| Digests y gestión de claves | Digest de códigos/access/refresh; JWKS público y claves privadas protegidas | Conservar; definir retención de claves publicadas acorde con TTLs y cachés |
| Flujos concurrentes | `transaction_id`, TTL de 10 minutos y máximo de 10 gates por sesión | Mejora real. Sigue habiendo una sola continuación en el cache del login inicial; no es independencia completa de todas las pestañas |
| Provisioning | Clientes autorizados parametrizados y límite por aplicación | Conservar como API propia; usar grant de máquina si se quiere interoperabilidad OAuth de provisioning |
| Políticas dinámicas `auth-rs-lib` | Permisos por endpoint, timeouts, caché y rechazo por defecto | Conservar. Esta librería no configura por sí sola validación bearer, issuer/audiencia o conversión de roles del JWT |

La selección de formato no cambia la exigencia de validar el recurso destinatario. La introspección ve revocación y permisos actuales; un consumidor que verifica un JWT localmente conserva la instantánea hasta su expiración o hasta un mecanismo adicional. Ese límite está explicado en [OIDC_CONFIGURATION.md](C:/Dev/Proyectos/Release/auth-server/docs/OIDC_CONFIGURATION.md).

## Duplicidades y mejoras de mantenimiento

La eliminación de `UserInfoService` evita dos implementaciones de identidad diferentes: `IdentityClaims` es compartido y el controlador usa el principal realmente autenticado. `ApplicationAccessClaims`, `TokenPolicy` y `AuthorizeRequests` separan también responsabilidades que antes estaban mezcladas. Son cambios útiles y no necesitan revertirse para cumplir OIDC.

Quedan oportunidades concretas:

1. Unificar parsing, validación y emisión de errores de autorización. Hoy el filtro de duplicados, MVC, el parser de POST y las excepciones del servicio tienen caminos distintos; S2 y S3 muestran el coste de esa separación.
2. Vincular `oidc.provisioning-clients` una sola vez. Existe como campo de `OidcProperties`, pero `ProvisioningAccessService` vuelve a inyectar la propiedad con `@Value`.
3. Reducir compatibilidad interna a medida que caduque: contexto único `auth.ctx` junto al mapa de transacciones y overloads antiguos de controladores. No eliminarlos antes de verificar sus consumidores.
4. Revisar la utilidad de `OidcAuthorizeEntryPoint` tras permitir `/authorize` y resolver la autenticación en el controlador. El callback de login y el cache requieren una responsabilidad clara.
5. Mantener un único contrato de permisos del front. `AuthService.authorities()` mira los claims del ID token, mientras el portal usa correctamente `PermissionsService` y `/admin/me`; el primer helper tiene poco valor con los ID tokens actuales sin roles.
6. Obtener o permitir configurar endpoints mediante Discovery en el RP. Hoy el front construye `/authorize`, `/token`, `/userinfo`, `/jwks` y `/logout` a partir del issuer; funciona con este servidor, pero limita otros proveedores.
7. Completar prefijos y marca configurables en login/password/portal, y planificar almacenamiento compartido de sesión/límites si se despliega en varias instancias. Son límites del producto, no carencias de Core.

El motor sigue siendo propio; no hay una migración a Spring Authorization Server en esta actualización. Para seguir manteniéndolo, hace falta ampliar pruebas por requisitos y ejecutar la suite oficial del perfil. Migrar el motor es una opción de mantenimiento, no una condición que imponga OIDC ni motivo para perder los gates o políticas existentes.

## Prioridad propuesta

1. Corregir S1–S4 y C1–C2, convirtiendo estos diagnósticos en regresiones verdes dentro de las suites habituales. Primero identidad solicitada y estado del refresh; después errores/modes y metadata.
2. Fijar el contrato del perfil: Code + S256, clientes preconfigurados, modos query, firma global, claims ofrecidos y política explícita de consentimiento offline. Las capacidades personalizables deben respetar ese contrato.
3. Ejecutar la suite oficial del perfil y una prueba con un RP independiente, seguida de validación del despliegue/proxy.
4. Añadir potencia donde aporte valor: Discovery del cliente, ACR ligado a MFA, claims por cliente/scopes, logout distribuido, PAR y autenticación de cliente asimétrica. Evaluar DPoP o mTLS si se necesitan tokens ligados al poseedor.

La flexibilidad debería concentrarse en políticas, claims, MFA, duración y formato de access token. Los significados de parámetros y errores deben permanecer estables entre personalizaciones.
