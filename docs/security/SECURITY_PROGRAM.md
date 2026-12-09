# Programa vigente de seguridad y aceptación

Resumen vigente reconciliado el **27-11-2026**. El alcance es el monorepo: `apps/auth-server`, `apps/portal-admin`, `libs/auth-rs-lib` y `libs/auth-rs-lib-java8`. Las evidencias fechadas de las secciones siguientes conservan su árbol y entorno; no se convierten en pruebas nuevas por actualizar este resumen.

## Estado vigente

- **Release:** `0.1.0-SNAPSHOT`; no aceptada para producción. El dossier de
  [aceptación y riesgos residuales](ACCEPTANCE_DOSSIER_2026-10-22.md) separa cobertura de
  pruebas, seguridad de staging y criterios de release.
- **ASVS:** referencia ASVS 5.0.0. La matriz tiene **345** controles: **229** con aplicabilidad por determinar, **18** exclusiones propuestas y **98** aplicables al leer `asvs-controls.csv` el 27-11. Los estados son 229 pendientes de verificación completa, 20 pendientes de revisión, 48 parciales, 42 implementados con evidencia local y 6 brechas; no equivalen a conformidad. La [revisión L3 fechada](REVISION_ASVS_L3.md) y el [inventario V16](INVENTARIO_DE_REGISTROS.md) conservan sus resultados y alcance originales.
- **Panel ASVS:** estimación por global, aplicación y cliente con la configuración efectiva (P1.4-A, DA-35): política MFA unificada, métodos de inicio y las tres capas de sesión con el techo del servidor. El mapa `asvs-ajustes.csv` tiene 16 propuestas sin evidencia completa; la clasificación interna de factores y perfiles no acredita un nivel ASVS. La revisión de controles/exclusiones es P1.4-B y la vista de la matriz es P2.5. No hay un nivel que Cons deba declarar a mano ni se afirma conformidad L2/L3.
- **Decisiones de acceso:** MFA externo nunca aceptado; SAML fuera del alcance inicial por decisión de seguridad, reconsiderable solo con necesidad concreta y autorización de Cons. MFA propio por ámbito y rol integrado en #222; los recorridos P2.25-A están implementados en `codex/mfa-evidencia-factores`, pendientes de CI e integración. La prevención de dejar cuentas sin método sigue pendiente en P2.25-B. Sesiones/BFF y transferencia de sesiones integrados en `main` `a4f9605` (#227); este chat no los ha desplegado.
- **Dependencias:** sin excepciones vigentes; SUP-01 (`picomatch`) se cerró el 03-12-2026 al retirarse el aviso; los resultados de SCA antiguos que aparecen abajo son evidencia fechada, no una auditoría actual de dependencias.
- **OIDC:** las suites locales de servidor, portal y consumidor comprueban contratos y flujos
  seleccionados. No se ejecutó certificación oficial de OpenID ni retest independiente.
## Evidencia de la revisión del 30 de octubre de 2026

Los recuentos y umbrales siguientes corresponden a esa revisión. El umbral vigente de líneas del servidor es 95 % (CLAUDE.md §7); un gate histórico no lo sustituye.

- **auth-server:** con JDK 25, `mvnw -f apps/auth-server/pom.xml -Psecurity-audit clean verify
  spotbugs:spotbugs` ejecutó 1.058 pruebas, 0 fallos, 0 errores y 5 omitidas. El gate JaCoCo
  de 90 % en ambas métricas pasó: 95,73 % de líneas y 90,96 % de ramas. SpotBugs encontró
  428 observaciones (117 prioridad 2 y 311 prioridad 3), ninguna prioridad 1, cero clases
  ausentes y cero errores de análisis.
- **SAST:** cada fila de [static-findings.csv](static-findings.csv) incluye decisión, estado,
  responsable y razón. 172 filas son marcadores de inventario de endpoints; 0 quedan con
  revisión de código diferida; 233 tienen una revisión documentada, incluidas 67 observaciones
  con inmutabilidad verificada. Ninguna se presenta como falso positivo genérico. Los cambios de
  esta campaña reducen mensajes de excepción en logs BFF y del servidor estático.
- **SCA:** OSV no encontró avisos en 154 coordenadas públicas del servidor ni 38 de la biblioteca
  ([servidor](evidence/osv-server-2026-10-22.json),
  [biblioteca](evidence/osv-library-2026-10-22.json)). En portal-admin, tras fusionar el PR #15,
  `npm audit` completo y runtime devuelven cero; Vite queda en 8.3.4 con override limitado a
  `@angular/build`. Véase la [evidencia de npm](https://github.com/construk/portal-admin/blob/main/docs/audit/npm-remediation-2026-10-22.json).
- **Operación:** OPS-05 validó en staging Gmail/STARTTLS, carga bajo el perfil acordado, TLS de
  PostgreSQL y backup/restauración Restic. El informe registra sus medidas y limitaciones; no
  acredita alta disponibilidad ni capacidad equivalente en producción.

## Triage estático

El CSV vigente se regenera a partir del informe XML de SpotBugs:

```powershell
python scripts/export_static_findings.py apps/auth-server/target/spotbugsXml.xml
python scripts/check_static_analysis.py apps/auth-server/target/spotbugsXml.xml
```

La primera orden aplica decisiones conservadoras por regla y deja cualquier regla desconocida
como `PENDIENTE_TRIAGE`. Los estados `REVISION_DIFERIDA` identifican asuntos que necesitan
revisión contextual de código, acordada para una etapa posterior. Los marcadores
`SPRING_ENDPOINT` inventarían rutas y no prueban por sí solos una autorización correcta. Entre
los controles documentados están SQL fijo con parámetros, longitudes máximas para las expresiones
regulares examinadas, allowlist para el identificador de correlación, cookies BFF seguras y
comparación de digests con `MessageDigest.isEqual`.

El retest del 30-10-2026 confirmó que `BffHttp.Response` copia el mapa de cabeceras y cada lista
de valores a colecciones inmutables. `BffHttpTest.responseHeadersAreDefensivelyCopiedAndUnmodifiable`
comprueba que las mutaciones del mapa/listas de origen no alteran la respuesta y que el accessor no
permite mutaciones. La observación `EI_EXPOSE_REP` restante en el accessor generado se marca como
revisada con esa evidencia; su constructor ya no retiene la referencia mutable.

En el retest de DTOs, `RecordCopies` hace copias no modificables de las colecciones recibidas por
`ConfigDocument` y sus tipos anidados, `ConfigImportRequest`, `ConfigImportResult`,
`ClientCreateRequest`, `ClientUpdateRequest` y `ClientResponse`. Las colecciones nulas siguen siendo
nulas y los elementos nulos no se descartan; las cadenas son inmutables, por lo que una copia
superficial es suficiente. `RecordCopiesTest` cubre aislamiento del origen y rechazo de mutaciones
en los accessors, y `ConfigTransferApiTest` vuelve a verificar el binding y los flujos JSON de
importación/exportación. Los 29 hallazgos de estos tipos se etiquetan como
`REVISADO_CON_INMUTABILIDAD`.

El retest de este ciclo amplía la comprobación a `TokenIntrospectionResult`: el record copia de
forma no modificable sus claims, scopes y authorities, y `OpaqueTokenIntrospectorCustom` enriquece
una copia local de los claims. `TokenIntrospectionResultTest` verifica aislamiento frente a cambios
del origen, rechazo de mutaciones desde los accessors y preservación de colecciones nulas y
elementos nulos. De los seis avisos que se observaban antes del cambio, tres accesores se clasifican
como revisados con esta evidencia y tres ya no aparecen en ese análisis.

El mismo retest verificó `OidcClaimsRequest.Request`: el constructor compacto copia sus cuatro
conjuntos y dos mapas, y `OidcClaimsRequestTest.requestSnapshotsAndProtectsAllCollectionComponents`
comprueba aislamiento de las colecciones de origen y rechazo de mutaciones por todos los accessors.
Los seis avisos P2 concretos de este record se reclasifican con esa evidencia; no se ha añadido
supresión general ni se han cerrado reglas desconocidas.

El retest de la iteración anterior cubrió `AdminUserDetailsResponse` y `AppRolesResponse`: las
listas exteriores y anidadas se copian a colecciones inmutables, conservando `null` cuando la
colección de entrada es nula. `AdminUserDetailsResponseTest.snapshotsAndProtectsTheUserDetailsResponseCollections`
comprueba aislamiento del origen y rechazo de cambios por los accessors. De los seis avisos P2 de
estos records, tres se clasificaron con esa evidencia y tres ya no aparecieron en el análisis.

El retest de la iteración anterior cubrió `SessionSecurityResponse`: el constructor compacto copia
las listas de mejoras y advertencias en colecciones no modificables. `SessionSecurityResponseTest` comprueba el
aislamiento frente a cambios del origen, el rechazo de mutaciones por los accessors y la
preservación de `null`. De los cuatro avisos P2 previos, dos se clasificaron con esa evidencia y dos
ya no aparecieron en aquel análisis.

El retest de la iteración anterior cubrió las colecciones de `SecurityInsightsService.Locks`,
`SecurityInsightsService.FailedAttempts` y `SecurityInsightsService.LogoutDeliveries`. Sus
constructores compactos copian cinco listas en colecciones no modificables.
`SecurityInsightsResponseCollectionsTest` comprueba el aislamiento frente a cambios del origen, el
rechazo de mutaciones por los accessors y
la preservación de `null`. De diez avisos P2 previos, cinco se clasifican con esta prueba y cinco
ya no aparecen. En ese retest el inventario contenía 450 observaciones (139 P2 y 311 P3), de las
que 192 seguían diferidas (72 P2 y 120 P3). No había P1, errores de análisis ni clases ausentes.

El retest de la iteración anterior cubrió `ActivityInsightsService.Activity`: las listas de series y
avisos se copian a colecciones no modificables y conservan `null` cuando la entrada es nula.
`ActivityInsightsResponseCollectionsTest` verifica aislamiento frente a cambios del origen,
rechazo de mutaciones por los accessors y preservación de `null`. De los cuatro avisos P2 previos,
dos accesores se clasifican como revisados con esa prueba y dos avisos del constructor ya no
aparecen. En ese retest el inventario contenía 448 observaciones (137 P2 y 311 P3), de las que
188 seguían diferidas (68 P2 y 120 P3). No había P1, errores de análisis ni clases ausentes.

El retest de la iteración anterior cubrió `AppAdminUsersUpdateRequest`,
`ClientAudiencesUpdateRequest`, `EndpointPolicyRolesRequest`, `ProvisionUserRequest` y
`UserRolesUpdateRequest`. Sus constructores compactos copian las listas de entrada en colecciones
no modificables y mantienen `null` cuando la colección es nula. `AdminRequestCollectionsTest`
comprueba aislamiento frente a cambios del origen, rechazo de mutaciones por los accessors y
preservación de `null`. De los diez avisos P2 previos, cinco accesores se clasifican con esta
prueba y cinco avisos de los constructores ya no aparecen. El inventario vigente contiene 443
observaciones (132 P2 y 311 P3), de las que 178 siguen diferidas (58 P2 y 120 P3). No hay P1,
errores de análisis ni clases ausentes.

El retest de la iteración anterior cubrió once respuestas administrativas y de aprovisionamiento:
`AdminMeResponse`, `ConsentResponse`, `CoordinateCardGenerateResponse`,
`EndpointPolicyResponse`, `PagedResponse`, `ProvisionUserDetailsResponse`,
`ProvisionUserResponse`, `ProvisionUserSummaryResponse`, `SecurityRuleDto`, `SessionResponse` y
`UserSummaryResponse`. Sus constructores compactos copian listas o mapas a colecciones no
modificables y conservan `null` cuando la entrada es nula. `AdminResponseCollectionsTest` verifica
el aislamiento frente a cambios del origen y el rechazo de mutaciones de los accessors para las
once respuestas. De los 22 avisos P2 anteriores, once accesores se clasifican con esta prueba y
once avisos de los constructores ya no aparecen. El inventario de ese retest contenía 432
observaciones (121 P2 y 311 P3), de las que 156 seguían diferidas (36 P2 y 120 P3). No había P1,
errores de análisis ni clases ausentes.

El retest de esta iteración cubrió `PersonalDataService.Photo`, que encapsula una foto personal en
un array de bytes. El constructor compacto conserva una copia de entrada y el accessor devuelve
otra copia; `PersonalDataPhotoTest` comprueba aislamiento frente a cambios del array original,
mutaciones de una copia obtenida y preservación de `null`. Los dos avisos P2 de exposición de
representación de ese record ya no aparecen en SpotBugs. El inventario vigente contiene 430
observaciones (119 P2 y 311 P3), de las que 154 siguen diferidas (34 P2 y 120 P3). No hay P1,
errores de análisis ni clases ausentes.

El retest de la iteración anterior cubrió el recuento de capacidad en `JdbcRateLimitStore.allow`. Si la
consulta `COUNT(*)` devuelve `null`, el método deniega la creación del bucket antes de ejecutar el
upsert; `JdbcRateLimitStoreTest.deniesNewBucketWhenCapacityCountIsUnavailable` verifica este
comportamiento. El aviso P2 `NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE` ya no aparece en SpotBugs.
El inventario de esa iteración contenía 429 observaciones (118 P2 y 311 P3), de las que 153
seguían diferidas (33 P2 y 120 P3). No había P1, errores de análisis ni clases ausentes.

El retest vigente cubrió `BackchannelDestinationPolicy`, que autoriza orígenes HTTPS exactos y
fija las direcciones numéricas a las que puede conectarse el cliente backchannel. La política
ahora copia el mapa de configuración y sus listas al construirse, y solo consulta esa instantánea
no modificable; `BackchannelTransportTest.destinationPolicySnapshotsMutableConfiguration`
demuestra que cambiar el mapa o una lista originales no altera los orígenes permitidos ni las IP
fijadas. `BackchannelLogoutTest` carga el destino de prueba antes de inicializar el contexto,
coherente con la configuración inmutable de la aplicación. El aviso P2 `EI_EXPOSE_REP2` de la
política deja de aparecer. El inventario de esa iteración contenía 428 observaciones (117 P2 y
311 P3), de las que 152 seguían diferidas (32 P2 y 120 P3). No había P1, errores de análisis ni
clases ausentes.

El retest vigente revisó `WEAK_MESSAGE_DIGEST_SHA1` en `BreachedPasswordChecker.sha1`. SHA-1 se
usa solo para la búsqueda de Pwned Passwords: el contrato de [HIBP Range API](https://haveibeenpwned.com/API/v3#PwnedPasswords)
requiere SHA-1 por defecto, transmite los primeros cinco caracteres del hash y coteja localmente
los sufijos devueltos. La prueba
`BreachedPasswordCheckerTest.httpRangeRequestSendsOnlyTheFiveCharacterHashPrefixAndEnablesPadding`
comprueba la ruta de una petición HTTP real contra un servidor local y la cabecera `Add-Padding: true`;
las pruebas existentes cubren el cotejo local y el descarte de entradas de padding con recuento
cero. El algoritmo no se usa para almacenar credenciales, autenticar ni firmar tokens. La decisión
se limita a esta clase y método; otras observaciones SHA-1 permanecen sin esta excepción. El aviso
permanece visible en SpotBugs pero se clasifica `REVISADO_CON_CONTROLES` con esta evidencia. El
inventario de ese retest contenía 428 observaciones (117 P2 y 311 P3), de las que 151 seguían diferidas
(31 P2 y 120 P3). No hay P1, errores de análisis ni clases ausentes.

El retest del 04-11 revisa `RV_RETURN_VALUE_IGNORED_NO_SIDE_EFFECT` en la llamada concreta
`HttpServletRequest.changeSessionId()` de `PasskeyLoginController.verify`. La llamada rota el ID
de la sesión existente; su retorno es el nuevo identificador y no se necesita para continuar.
`PasskeyFlowTest.passkeyAloneSignsInWithoutPasswordAndSkipsTheSecondFactor` comprueba el cambio
del ID y que el flujo termina con un código de autorización. El exportador distingue la clase,
método y firma invocados; otros retornos ignorados mantienen su triage anterior. El análisis local
generó 428 filas y el cambio de clasificación afecta solo a esta: quedan 150 diferidas (30 P2 y
120 P3). La prueba usa MockMvc; no demuestra por sí sola el comportamiento de un contenedor real.

En el retest posterior, `OAuthParameterFilter` devuelve un mapa sin modificaciones estructurales
y copias de sus arrays: un filtro posterior no puede alterar los valores validados mediante
`getParameterMap()` o `getParameterValues()`. `AuthenticationFiltersTest` comprueba ambos accesos,
el tratamiento del parámetro `resource` vacío y la omisión de otros valores vacíos. El nuevo
análisis SpotBugs contiene 427 observaciones (116 P2 y 311 P3), 120 diferidas (0 P2 y 120 P3);
el aviso `EI_EXPOSE_REP` del wrapper ya no aparece. La copia no convierte en confiables los
parámetros del cliente ni sustituye las validaciones de OAuth.
El 04-11-2026, `npm run e2e` compiló y levantó un stack Docker aislado; los grupos
`platform-opaque` y `email-smtp` finalizaron con estado `passed` y el entorno se limpió.
Esta comprobación local no acredita un despliegue en producción.

La revisión del proxy BFF también detectó que una consulta con escapes de porcentaje
incompletos o no hexadecimales podía llegar a la construcción de la URI y provocar una
excepción. El proxy los rechaza con 400 antes de reenviar; `BffApiProxyTest` cubre los
escapes inválidos, el límite de longitud y la conservación de consultas codificadas válidas.
Esta corrección no resuelve por sí sola la revisión completa de entrada HTTP del BFF.
El 04-11-2026, `npm run e2e` compiló y arrancó el stack aislado: plataforma registró
28 casos aprobados y 10 omitidos, y SMTP 4 aprobados. El perfil de plataforma omitió los
casos específicos del contrato BFF; la prueba de consulta del proxy se ejecutó con MockMvc.
La ejecución local no acredita el despliegue en producción.

En una revisión posterior del transporte BFF se corrigió el límite de respuestas del OP:
antes se verificaba después de cargar el cuerpo completo; ahora se limita durante la recepción.
`BffHttpTest` verifica el tamaño máximo aceptado y el rechazo de un cuerpo fragmentado excesivo
antes de que el emisor cierre la respuesta. El timeout de la petición sigue aplicándose.
El 04-11-2026, el stack aislado compiló y pasó `npm run e2e`: 28 casos de plataforma
aprobados y 10 omitidos, más 4 de SMTP aprobados. Los casos específicos del contrato BFF
se omitieron en ese perfil; la protección de tamaño se probó con un servidor HTTP local.

En otra ejecución del 04-11-2026, `verify_browser.ps1 -Passkeys` pasó los cuatro casos
WebAuthn en OPAQUE y JWT. `verify_cluster.ps1` pasó las pruebas de dos nodos, incluyendo
pérdida y sustitución de un nodo, rotación de claves y caída/recuperación de PostgreSQL.
La suite confirmó estado autenticado compartido, recuperación de autorización silenciosa
en 5,0 s (límite: 30 s) y autorización/token/userinfo en menos de 0,4 s. La revisión encontró
que `/login/passkey/*` no coincidía con la ruta `/login` exacta del filtro de bloqueo; ahora
esas rutas toman el bloqueo distribuido y responden 503 sin ejecutar el flujo si no se obtiene.
`AuthorizationSessionLockFilterTest` verifica status, options y verify, tanto con bloqueo
adquirido como con timeout. La suite de clúster no ejecuta una ceremonia passkey entre nodos;
esa parte se cubre con la suite WebAuthn de navegador en ambos formatos.

En la iteración del 30-10-2026 se construyeron imágenes candidatas desde el árbol actualizado y se
levantó el stack `deploy/test`; las comprobaciones de salud de la base, Auth Server, portal,
gateway y Mailpit pasaron. `npm run e2e -- --project=platform-opaque` pasó 26 casos y omitió 10
por condiciones del perfil. En el retest del límite del rate limiter se repitió esa validación
desde un paquete limpio; volvieron a pasar los health checks y los 26 casos. El comando retiró el
stack, volúmenes e imágenes temporales al
terminar. Esto acredita el despliegue y los flujos en el entorno local aislado, no en staging ni
en producción.

En esta iteración, `npm run e2e -- --project=platform-opaque` volvió a construir el JAR del servidor,
portal y consumidor de prueba, levantó PostgreSQL, Auth Server, portal, gateway y Mailpit en el
stack aislado, y terminó con 26 casos aprobados y 10 omitidos por el perfil. El script esperó la
salud de los servicios y retiró contenedores, volúmenes, redes e imágenes temporales. El resultado
no acredita un despliegue en staging ni en producción.

En el retest de `BreachedPasswordChecker`, las 42 pruebas de scripts de análisis pasaron y se repitió
`npm run e2e -- --project=platform-opaque`: el build local limpió y empaquetó el servidor, levantó
el stack aislado con healthchecks y completó 26 casos con 10 omitidos por perfil. El script retiró
contenedores, volúmenes, redes e imágenes temporales al finalizar. Esta evidencia es local; no
representa staging ni producción.

El gate actual detiene prioridad 1 y análisis incompleto; su éxito no equivale a ausencia de
vulnerabilidades. Antes de una release deben resolverse o aceptarse explícitamente los riesgos
residuales, incluida la revisión de las filas diferidas.

## Criterios de aceptación

Antes de promover una release, el responsable debe completar aplicabilidad y evidencia ASVS,
cerrar o aceptar los hallazgos con propietario y vencimiento, completar revisión independiente
de los cambios de autenticación/autorización/criptografía y repetir pruebas en un staging
representativo. La conformidad OIDC requiere validación de interoperabilidad contra el perfil y
flujos definidos; no se infiere de que el servidor publique discovery ni de que sus pruebas
unitarias pasen. Los checks y cobertura de CI son necesarios, pero no bastan para aceptar una
release.

## Evidencia histórica

El baseline de 7 de octubre se conserva en
[SECURITY_PROGRAM_2026-10-07.md](../history/SECURITY_PROGRAM_2026-10-07.md); sus recuentos y
versiones no describen el estado actual. El inventario antiguo de dependencias también se
conserva en [evidence/dependency-findings-2026-10-07.csv](evidence/dependency-findings-2026-10-07.csv)
y las observaciones estáticas anteriores en
[evidence/static-findings-2026-10-07.csv](evidence/static-findings-2026-10-07.csv). El resumen
ejecutado de esa fecha está en [evidence/evidence-summary-2026-10-07.json](evidence/evidence-summary-2026-10-07.json).

El 04-11-2026 se revisaron en código las 29 observaciones de prioridad 2 que seguían diferidas
(`static-findings.csv`): 26 constructores `EI_EXPOSE_REP2` de beans singleton de Spring que solo
guardan colaboradores inyectados (propiedades, `JdbcTemplate`, `ObjectMapper`, `DataSource`,
servicios) —se comprobó que ningún código de producción invoca los setters de las clases de
propiedades fuera del enlace de Spring—, el envoltorio `FlowSession`, la sincronización deliberada
sobre la `HttpSession` en `PreAuthContext.persist` y la igualdad por `username` único heredada por
`SecurityUser`. Quedan `REVISADO_CON_CONTROLES` con su justificación. No es una prueba de
ausencia de vulnerabilidades: quedan 120 observaciones de prioridad 3 diferidas. La clasificación
se aplicó al CSV y a `scripts/export_static_findings.py` (por clase y método `<init>`) sin ejecutar
SpotBugs en local; la próxima regeneración con SpotBugs lo confirmará o dejará abiertas las filas
cuyo método no coincida.

También el 04-11-2026 se revisaron 14 observaciones de prioridad 3 con sumidero concreto, en
`REVISADO_CON_CONTROLES`: cinco `CRLF_INJECTION_LOGS` (los valores registrados son identificadores,
constantes o nombres de clase, nunca entrada de la petición), `XSS_SERVLET` en
`AuthorizationSessionLockFilter` (solo se escriben dos literales fijos), dos `SERVLET_CONTENT_TYPE`
(la cabecera solo se compara y un valor inválido da 415), `SERVLET_HEADER_USER_AGENT` (etiqueta de
conjunto cerrado, hash y texto recortado a 256), tres `RV_RETURN_VALUE_IGNORED` (`getCreationTime`
se usa a propósito para detectar sesiones invalidadas) y dos `REC_CATCH_EXCEPTION` (traducción a un
500 genérico y fallo cerrado a `invalid_client`). Quedan 106 observaciones de prioridad 3 diferidas
(principalmente normalización Unicode, entradas HTTP y cláusulas `throws`). Misma limitación: el CSV
se actualizó sin ejecutar SpotBugs en local.

El 04-11-2026 se revisaron además las 35 observaciones de entrada HTTP (`SERVLET_PARAMETER`,
`SERVLET_HEADER` y `SERVLET_QUERY_STRING`) en 16 clases, ahora `REVISADO_CON_VALIDACION`: el BFF
reenvía solo cabeceras de una lista blanca y valida ruta y query; `BffCsrf` compara Origin,
Sec-Fetch-Site y el token CSRF sin reflejarlos; las cabeceras de dispositivo se guardan como hash o
recortadas; los parámetros OAuth y `transaction_id` se validan por valor único y UUID; los
endpoints sensibles rechazan query string; y las claves del rate limiter se acotan y se hashean.
La clasificación es por tipo y clase (`TRIAGE_BY_CLASS`), de modo que un aviso nuevo del mismo tipo
en esas clases también quedaría cubierto: revisar el diff del CSV si aparecen. Quedan 71
observaciones de prioridad 3 diferidas: 39 de normalización Unicode, 22 de
`throws RuntimeException` y 10 de `throws Exception`. Sin ejecutar SpotBugs en local.

Por último, el 04-11-2026 se resolvieron las 71 observaciones restantes. `AuthorizationService.redirectError`
ahora devuelve `OAuthRedirectException` en vez de `RuntimeException` (mismo comportamiento), lo que elimina
22 avisos `THROWS_METHOD_THROWS_RUNTIMEEXCEPTION`; sus filas se retiraron del CSV, que pasa a 405.
Las 39 `IMPROPER_UNICODE` son comparaciones de tokens de protocolo ASCII con `equalsIgnoreCase` o
`toLowerCase(Locale.ROOT)`, canonicalización de host con `IDN.toASCII(USE_STD3_ASCII_RULES)`,
normalización de correo sin Unicode y una búsqueda de administración (`StringUtils`); ninguna
normaliza issuers, redirect URI ni parámetros OAuth. Las 10 `throws Exception` son el API de
Spring Security (`SecurityConfig`, fallo cerrado al arrancar) y `PemUtils` (los llamantes fallan
cerrado). Ninguna fila queda `REVISION_DIFERIDA`. Limitaciones: no se ejecutó SpotBugs ni el build
completo en local (el contenedor no tiene JDK 25), así que la regeneración del inventario y la CI
deben confirmar estos cambios; y esto resuelve el triage del análisis estático, no sustituye la
revisión manual de las áreas sensibles.

## Revisión manual de áreas sensibles (P1.5), 03-12-2026 (evidencia **local**, lectura de código)

Primera área cerrada de la revisión manual: **recuperación de contraseña**
(`PasswordRecoveryRequests`, `PasswordRecoveryService`). Comprobado:

- La petición pública no busca la cuenta: guarda una intención cifrada (`SecretEnvelope`, contexto
  ligado a la clave del evento) y responde igual exista o no; la cuenta la resuelve el proceso de
  fondo. Sin enumeración por tiempo ni por respuesta.
- Solo se envía a cuentas activas con correo verificado (la verificación exige fecha), nunca si la
  contraseña o la época de seguridad cambiaron después de la petición; ventana máxima de 30 min,
  reenvío espaciado y tope por hora; una petición nueva anula el enlace anterior.
- El enlace lleva 256 bits aleatorios con formato estricto; un intento fallido se audita y se
  confirma (no se deshace con el error de política). El cambio pasa por fortaleza e historial,
  revoca sesiones y accesos (`revokeForRecovery`), anula códigos de correo pendientes, limpia los
  fallos y avisa por correo; auditoría `PASSWORD_RECOVERED`.
- El segundo factor sigue exigiéndose en el siguiente inicio de sesión: recuperar la contraseña no
  quita el MFA.

Sin hallazgos. Riesgos residuales aceptados: quien controle el buzón controla la recuperación (por
diseño; el MFA lo limita) y el enlace no está atado al navegador que lo pidió (permite abrirlo en
otro dispositivo). Superficies nuevas de esta tanda revisadas con STRIDE en DA-48 (redirecciones por
máquina) y DA-49 (marcas de entidad). Quedan por revisar a mano: emisión y validación de tokens,
sesiones, BFF y MFA. El inventario SpotBugs no se regeneró en local; lo hace el job `security` de la
CI.

## Revisión manual de áreas sensibles (P1.5), 09-12-2026 (evidencia **local**, lectura de código y pruebas)

Cierre de la revisión manual: **emisión y validación de tokens, sesiones, BFF y MFA**. Revisado:

- Tokens (`TokenService`): código de autorización de un solo uso (su reutilización revoca la
  familia), PKCE S256 con comparación en tiempo constante, rotación del refresh con detección de
  reutilización; introspección (`TokenIntrospectionService`, `IntrospectionService`) solo para
  clientes confidenciales y con audiencia coincidente.
- Sesiones del servidor: el inicio de sesión cambia el identificador (sin fijación) y
  `OpSessionManager` invalida por época de seguridad.
- BFF: `state`, `nonce`, PKCE y `auth_time` en step-up (`BffLoginController`), validación del ID
  token y del logout token (`BffOidcClient`), CSRF y bloqueo de renovación en el proxy
  (`BffApiProxyController`), `returnTo` saneado, transacciones y sesiones guardadas por hash.
- MFA (`MfaService`, `MfaController`, `TotpService`): 5 intentos por reto más bloqueo de la cuenta
  (`AccountSecurityService.onMfaFailure`) y TOTP sin reutilización del mismo paso.

Dos hallazgos corregidos con prueba:

1. **Una cuenta podía llenar el cupo global de sesiones del BFF** (10.000) y dejar sin portal a los
   demás. Ahora cada cuenta conserva como máximo 10 sesiones vivas; un inicio más cierra la más
   antigua (`BffSessionStore.MAX_SESSIONS_PER_SUBJECT`, memoria y PostgreSQL). Pruebas:
   `InMemoryBffSessionStoreTest`, `SharedStateJdbcTest`.
2. **Tokens de logout falsificados forzaban descargas del JWKS sin límite** en el endpoint público
   de back-channel logout. La recarga por clave desconocida queda espaciada a una cada 60 s
   (`BffOidcClient.JWKS_RELOAD_INTERVAL`). Prueba: `BffOidcClientTest`.

Riesgos residuales aceptados: el BFF no comprobaba el `acr` devuelto cuando pide `acr_values` (corregido
el mismo día en P2.21); el registro de `jti` del logout es por instancia y en memoria (repetirlo solo cierra de nuevo
sesiones ya cerradas); el refresh de una sesión expulsada por el cupo vive en el servidor hasta su
caducidad por inactividad (30 min); una rotación de claves menos de 60 s después de la última carga
retrasa la verificación hasta 1 min; `iss` es opcional en la vuelta del login (un único proveedor, sin
riesgo de confusión de emisor). Con esto la revisión manual de áreas sensibles de P1.5 queda completa.

## Hito de estabilización del 17-11-2026 (evidencia **local**)

Rama `claude/entrada-stargold-t3` (P2.13, P2.14 portal y correcciones del hito), revisada desde
`dbf0cfb` por los revisores de seguridad, técnico, contratos y UX. Nivel de evidencia: **local**, en
el VPS de desarrollo con imágenes Docker (Temurin JDK 25, Node 24.21). No acredita CI, staging ni
producción.

- Servidor: `./mvnw -Psecurity-audit clean verify spotbugs:spotbugs` → 1317 pruebas, 0 fallos,
  6 omitidas; cobertura de líneas 95,57 % y de ramas 90,04 % (umbrales cumplidos);
  `check_static_analysis.py`: 504 observaciones, ninguna de prioridad alta sin revisar.
- Portal: formato, tipos, lint, 205 pruebas, build de producción, contratos y catálogo en verde.
  `npm audit` encontró GHSA-fc5q-39xc-vjpf (ReDoS en `picomatch` ≤ 4.0.7, dependencia de
  desarrollo) sin versión corregida publicada. Cons decidió una excepción temporal (SUP-01), descrita
  más abajo.
- Hallazgo grave corregido: `/provision/**` aceptaba el token Bearer de una persona y el atajo de
  superadministrador concedía alta y lectura de usuarios en cualquier aplicación sin step-up. Ahora
  solo valen tokens de máquina (`SEC-AUTHZ-16`). Medios corregidos: correo sin distinguir mayúsculas
  en el registro (`SEC-AUTHN-13`), límite por enlace de nombres de usuario, eventos de outbox de
  tipo desconocido (`SEC-RESILIENCE-07`), alcance de los eventos de bloqueo, concurrencia del
  webhook, retención y supresión de las solicitudes de alta.
- No ejecutado en local: e2e de navegador, PostgreSQL real con las migraciones del 17/18/19-11,
  conformidad e interoperabilidad OIDC (cambió `acr`/`acr_values`) y k6. Se ejecutan en la CI del PR;
  la conformidad se lanza a mano porque su filtro de rutas no la dispara.

## Hito de estabilización del 26-11-2026 (evidencia **local**)

Rama `claude/project-thread-xsnjcf` sobre `main` en `a51d885` (cambios desde el hito del 17-11:
#205–#212), revisada por los revisores de seguridad, técnico, contratos y UX. Nivel de evidencia:
**local**, en el contenedor de la sesión con imágenes Docker (Temurin JDK 25) y Node 22. No acredita
CI, staging ni producción.

- Servidor: `mvn -Psecurity-audit clean verify spotbugs:spotbugs` → 1343 pruebas, 0 fallos,
  6 omitidas; cobertura de líneas 95,55 % y de ramas 90,05 % (umbrales cumplidos); SpotBugs 509
  observaciones, las mismas que `main`.
- Portal: formato, tipos, lint, 227 pruebas, build de producción, contratos (148 endpoints),
  catálogo y `npm audit` en verde.
- Hallazgo grave corregido: `acr_values=urn:construk:acr:mfa` podía cambiar una llave de acceso
  fijada por el cliente o la persona por TOTP (`SEC-MFA-13`). Medios corregidos: el inicio de sesión
  tras el alta no registraba el acceso ni renovaba el token CSRF (`SEC-SESSION-11`); una carrera de
  correo se contestaba como «nombre en uso»; un fallo tras crear la cuenta daba 500; el secreto del
  enlace de alta salía del pepper (ahora aleatorio por solicitud); un reintento del outbox reabría
  solicitudes revocadas (`SEC-AUTHN-14`); `deploy/dev` sembraba credenciales conocidas. Detalle en
  DA-18.
- No ejecutado en local: e2e de navegador (requiere Node 24 y el servidor), PostgreSQL real,
  conformidad e interoperabilidad OIDC (cambió la elección de método con `acr_values`) y k6. Van a la
  CI del PR; la conformidad se lanza a mano.

## Hito de estabilización del 27-11-2026 (evidencia **local** y **CI**)

Rama `claude/project-thread-nldg83` sobre `main` en `33a73f5` (cambios #214–#220: multigrupo, API de
máquina, rediseño del portal, DPoP, correo como segundo paso, PAR, CSP, COOP/CORP e imágenes),
revisada por los revisores de seguridad, técnico, contratos y UX, y con `modern-web-guidance`
(`legacy-scan`: 0 hallazgos en las páginas alojadas; 1 en el portal descartado porque el proyecto
compila a ES2022).

- **Local** (sesión en la nube, JDK 21 con la edición temporal de `BffHttp`, sin Docker): pruebas
  afectadas del servidor en verde (device grant, API de máquina, invitaciones, imágenes, CSP,
  registro de rechazos); portal con formato, tipos, lint, 265 pruebas, build, contratos (158
  endpoints) y catálogo.
- **CI:** la suite completa con cobertura, PostgreSQL, e2e de navegador e imagen se ejecutan en el
  PR del hito; la conformidad OIDC se lanzó a mano sobre la rama. El resultado queda en el PR.
- Hallazgo **medio** de seguridad corregido: el device grant emitía tokens al portador a un cliente
  que exige DPoP (V10.4.14). Medios de la API de máquina corregidos: miembros desconocidos para la
  aplicación visibles, roles que ampliaban el alcance de la máquina, quitar miembros con roles
  ajenos, sin tope de grupos por aplicación, invitar revocaba invitaciones de otra aplicación.
  Otros: `/csp-report` sin límite y con etiquetas de métrica libres, JPEG con metadatos entre
  escaneos. Detalle en DA-24; lo menor en P2.24.
- Pendiente de Cons: respuestas distintas de la API de máquina al dar de alta un correo que ya
  existe (enumeración entre aplicaciones, DA-24 punto 7).

## Excepciones temporales de avisos de dependencias

`config/security/advisory-exceptions.json` es la única lista de excepciones. La leen `npm audit` del
portal (`apps/portal-admin/scripts/audit.mjs`) y el escaneo OSV del lockfile
(`scripts/audit_npm_lock.py`, que las muestra aparte, en `accepted`). Cada entrada nombra el aviso,
los paquetes, la versión máxima instalada y una fecha de caducidad, y la decide Cons. Un aviso
distinto, otro paquete, una versión mayor o una fecha vencida siguen haciendo fallar la auditoría.

| Aviso | Paquete | Hasta | Decisión | Motivo |
|---|---|---|---|---|
| GHSA-fc5q-39xc-vjpf | `picomatch` ≤ 4.0.7 | 17-12-2026 | SUP-01, Cons, 17-11-2026 | ReDoS sin versión corregida publicada; solo dependencia de desarrollo (vite, vitest, eslint, Angular CLI), no llega a la imagen ni al portal servido. |

**Sin excepciones vigentes desde el 03-12-2026.** SUP-01 se cierra: GHSA-fc5q-39xc-vjpf fue **retirado** el 18-11-2026 (OSV: «no es un problema de seguridad», picomatch PR #235) y `npm audit --package-lock-only` del 03-12-2026 da 0 avisos con `picomatch` 4.0.7. Se retira la entrada de `config/security/advisory-exceptions.json`; si OSV volviera a listarlo, la auditoría fallaría y habría que decidir de nuevo.

## Hito de estabilización del 28-11-2026 (evidencia **local** y **CI**)

Rama `claude/project-thread-77vy7d` sobre `main` en `5d79573` (cambios #222–#232: MFA unificado y
evidencia por factor, métodos de inicio por ámbito, perfiles de sesión y tiempos del BFF, registro
de nombres, API de máquina de invitaciones y roles, API de cuenta y P2.25-B), revisada por los
revisores de seguridad, técnico, contratos y UX, y con `modern-web-guidance` (`legacy-scan`: 0
hallazgos en 36 archivos de las páginas alojadas; 1 en el portal, `js/copying-array-methods`,
descartado como en el hito anterior porque compila a ES2022; guía `accessibility` aplicada al aviso).

- **Local** (sesión en la nube, JDK 21 con la edición temporal de `BffHttp`, H2, sin Docker):
  pruebas afectadas del servidor en verde (política e impacto de MFA, API de administración,
  API de máquina, aprovisionamiento, transferencia, recuperación de factores, recorridos MFA);
  portal con formato, tipos, lint, 285 pruebas, build, contratos (169 endpoints) y catálogo
  (61 controladores, 296 mappings, 34 capacidades). No es evidencia de cobertura global.
- **CI:** suite completa con cobertura, PostgreSQL, e2e de navegador e imagen en el PR #232; el
  resultado queda en el PR. Sin cambios de protocolo OIDC desde #229: la conformidad no se relanza.
  Sin k6: P2.25-B no toca el camino caliente del login.
- Hallazgo **grave** corregido (P2.25-B, antes de integrarse): la medición de cuentas afectadas
  ignoraba el «exigir MFA» propio de la persona y podía dejar fuera del portal a un
  superadministrador sin avisar. **Medios** corregidos: las rutas antiguas que endurecen el MFA
  (campos del cliente y «Exigir MFA» de los límites) no pasaban por la medición; un cambio en otra
  aplicación se tomaba por «dejarte fuera del portal»; la medición recorría todas las cuentas aunque
  el cambio fuese de una aplicación; el aviso del portal perdía el foco al cerrarse, no nombraba el
  rol, decía que la persona podría entrar y dejaba el botón tras una lista de 50 cuentas; el error
  de nombre de usuario de la API de máquina no tenía código estable. Contradicciones guía↔código
  corregidas en MFA, métodos de inicio, apps nativas y administración por máquinas. Detalle en DA-33.
- **Decidido por Cons el 28-11 y corregido** (DA-33, DA-34): el perfil de la API de cuenta solo da
  correo con el scope `email` y teléfono con `phone` (minimización, también para clientes con
  identificador por pares); la sesión del portal aplica el menor entre el perfil del cliente y el
  tope de entorno y lo muestra en «Mi perfil → Sesiones». Evidencia local: `AccountApiTest`,
  `BffLoginFlowTest`, `BffSessionEndpointTest`, `InMemoryBffSessionStoreTest`,
  `SharedStateJdbcTest`; la suite completa, en la CI del PR. Lo menor, en P2.28 de la hoja.

## Hito de estabilización del 29-11-2026 (evidencia **local** y **CI**)

Rama `claude/project-thread-08odhw` sobre `main` en `db6c0dc` (cambios #233–#236: perfil de cuenta
por scope y sesión del portal, nivel ASVS con la configuración efectiva, transferencia de MFA y
métodos de inicio, remates DA-37), revisada por los revisores de seguridad, técnico, contratos y
UX, y con `modern-web-guidance` (`legacy-scan`: 0 hallazgos en el portal y 0 en las páginas
alojadas).

- **CI:** la suite completa del PR #236 (mismo contenido que `main` `db6c0dc`) pasó entera:
  `verify` con cobertura (1 550 pruebas), `postgresql`, `browser` (flujos, correo, passkeys y
  clúster), `portal`, `consumer`, `security` e `image`. Incluye en PostgreSQL real la prueba de 6
  sincronizaciones simultáneas del catálogo de roles. Las correcciones del hito se validan en la CI
  de su propio PR.
- **Local** (sesión en la nube, JDK 21 con la edición temporal de `BffHttp`, H2, sin Docker): 80
  pruebas del servidor afectadas por las correcciones (transferencia, catálogo de roles, API de
  administración, impacto de MFA) y 15 del portal, con formato y lint. No es evidencia de
  cobertura global.
- Sin cambios de protocolo OIDC ni del camino caliente del login desde el hito anterior: la
  conformidad y k6 no se relanzan.
- **Sin hallazgos graves.** **Medios** corregidos: cualquier reimportación de configuración
  recorría todas las cuentas (toda exportación lleva `mfaPolicy`), ahora solo si el MFA cambia; la
  vista previa de importación no anunciaba las cuentas afectadas ni explicaba el botón
  desactivado; la confirmación se desmarcaba en silencio. Menor corregido: el borrado de roles
  del portal no tomaba el cerrojo de la aplicación. Guías alineadas con el código (perfil,
  operaciones, catálogo, transferencia). Detalle en DA-38; lo menor, en P2.28 de la hoja.
- Sin evidencia de **staging** de estos cambios: el VPS de pruebas sigue en `a9be569`.

## Hito de estabilización del 30-11-2026 (evidencia **local** y **CI**)

Rama `claude/project-thread-pzfdvb` (PR #238) sobre `main` en `c6b8366`: remates DA-39 (API de
cuenta, importación en orden de código, grupos sin N+1, guías, selector de grupo), revisada por los
revisores de seguridad, técnico, contratos y UX, y con `modern-web-guidance` (`legacy-scan`: 0
hallazgos en las páginas alojadas, 36 archivos; 1 preexistente sin impacto en el portal, que este
PR no toca, anotado en la deuda).

- **CI:** la primera pasada del PR #238 (antes de las correcciones del hito) dio `verify` con
  cobertura, `security`, `image` y `consumer` en verde. La pasada con las correcciones es la
  puerta de integración del propio PR: no se fusiona sin `verify`, `postgresql`, `browser`,
  `security` e `image` en verde. El recuento de miembros (`size()`) lo ejercita en PostgreSQL real
  `AdminApiIntegrationTest` (lista `/admin/groups`), que el job `postgresql` ejecuta.
- **Local** (sesión en la nube, JDK 21 con la edición temporal de `BffHttp`, H2, sin Docker): 101
  pruebas del servidor afectadas tras las correcciones y el selector de grupo en Chromium con
  datos simulados. No es evidencia de cobertura global.
- Sin cambios de protocolo OIDC: la conformidad no se relanza. El camino caliente cambia a menos
  consultas al emitir tokens con grupos (una en lugar de una por grupo); no se ha medido con k6,
  que requiere una orden de Cons sobre el VPS.
- **Sin hallazgos graves.** **Medios** corregidos: el perfil escribía todas las columnas, así que
  un teléfono cambiado a la vez podía pisarse pese a lo que decía el comentario (ahora solo se
  escriben las que cambian); la lista de grupos por máquina pasaba todos los identificadores en
  un `IN` (ahora una consulta por aplicación). Menores corregidos: orden estable de los atributos
  de grupo en el token, aviso de error del selector anunciado dos veces, nombres de grupo que
  solo se parecen tratados como repetidos, guía y CHANGELOG precisados. Detalle en DA-40; lo
  menor que queda, en P2.28 de la hoja.
- Sin evidencia de **staging** de este PR: el VPS de pruebas está en `c6b8366` (#234–#237,
  desplegado el 30-11; Cons confirmó el login en Gestión), sin los cambios de #238.
