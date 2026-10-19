# Revisión de seguridad y calidad — 2026-10-07

## Resultado

Se revisaron `auth-server` y la biblioteca asociada `auth-rs-lib`, se corrigieron los hallazgos prioritarios y se incorporó una comprobación repetible. La versión local compila, supera las pruebas y valida los mappings y transacciones contra una MariaDB desechable. La aplicación real, sus datos y sus servicios externos no fueron modificados.

La entrega incluye código, regresiones, esquema sin datos privados, migración idempotente, configuración externa de secretos, SBOM, scripts de comprobación y guía de operación. No se creó un commit, no se publicó una versión y no se restauraron las eliminaciones previas de Dockerfile o CI.

El estado de producción depende de aplicar la migración, configurar secretos, cifrar o rotar claves existentes y validar el entorno y los consumidores. El procedimiento concreto está en [OPERATIONS.md](../OPERATIONS.md).

## Alcance y método

Se inspeccionaron el árbol de dependencias resuelto, configuración, controladores, cadenas de seguridad, servicios, persistencia, SQL, páginas estáticas y biblioteca de resource servers. Se combinaron revisión manual de los flujos de mayor riesgo, SpotBugs/FindSecBugs sobre el bytecode de todo el servidor, consultas OSV y escaneo local de secretos con Gitleaks.

Se preservaron la migración de namespace y los cambios que ya existían al comenzar. Las copias de referencia están en `.tmp/audit-baseline`, ignoradas por Git. El volcado privado `db/script.sql` se conservó y se excluyó; el esquema publicable se extrajo sin filas de usuarios, credenciales, tokens ni claves.

La gravedad de la tabla es una valoración del flujo observado, no una puntuación CVSS ni prueba de explotación contra el entorno real.

## Hallazgos corregidos

| Gravedad | Problema observado | Resultado de la corrección |
| --- | --- | --- |
| Alta | Un refresh token podía activar la introspección y convertirse en bearer para recursos | El introspector interno y el endpoint HTTP activan únicamente access tokens. La regresión HTTP comprueba ambos hints y rechaza refresh tokens |
| Alta | Los roles GLOBAL de un usuario se propagaban a tokens de otras aplicaciones | Los roles se limitan a la aplicación de la audiencia. La API administrativa exige además `GLOBAL_ADMIN` o su valor configurado |
| Alta | Un administrador de aplicación podía modificar identidad, contraseña o bloqueo compartidos por otras aplicaciones | Las mutaciones globales requieren superadministrador. GLOBAL queda fuera de la gestión delegada y la provisión se limita a su aplicación |
| Alta | El contexto de MFA/consentimiento podía sobrevivir a un cambio de cliente o solicitud | Se compara y copia la solicitud completa; cambiar usuario, cliente o parámetros elimina las aprobaciones y el reto anterior |
| Alta | La excepción de reutilización de refresh token deshacía la revocación por rollback | La excepción específica permite confirmar la transacción de detección y revoca los tokens de ese usuario y cliente |
| Alta | Las credenciales OAuth persistían en claro y el digest podía convertirse en una credencial si no se validaba el formato | Se almacenan digests de credenciales aleatorias. El prefijo almacenado no se admite como bearer y la comparación legacy es exacta |
| Alta | Las claves privadas se almacenaban como PEM sin cifrar | Las nuevas claves usan AES-256-GCM con clave externa. Se añadió una operación superadmin idempotente para cifrar las antiguas, verificada y pendiente de ejecución real |
| Alta | `contact` procedente del query string se interpolaba con `innerHTML` en el login | Se utiliza `textContent`; el JavaScript se sirve desde archivos compatibles con una CSP sin scripts inline |
| Alta | La resolución alternativa del portal SPA podía construir recursos sin la comprobación de contención del resolver | Se utiliza el resolver de Spring también para el fallback, conservando la validación de ubicación |
| Alta | Dependencias antiguas coincidían con avisos publicados de seguridad | Se actualizaron versiones, se aplicaron overrides de seguridad de Tomcat/Jackson y se retiraron dependencias sin uso |
| Media | Un redirect no registrado podía recibir errores OIDC en `prompt=none` | La validación de cliente y redirect ocurre antes de redirigir. El estado se codifica preservando query parameters registrados |
| Media | Los códigos de autorización no se consumían de forma atómica | La consulta bloquea la fila y el canje usa READ COMMITTED. Solo una petición concurrente obtiene tokens |
| Media | MariaDB podía devolver un error interno al disputar un código bajo el aislamiento anterior | La prueba real detectó el fallo que H2 no mostraba; el segundo canje ahora recibe `invalid_grant` |
| Media | Grants, scopes y PKCE no se validaban de forma coherente | Se comprueban tokens de scope exactos, grants registrados, formato y longitud de S256 y autenticación de clientes públicos/confidenciales |
| Media | Cambiar contraseña, bloquear identidad o retirar consentimiento dejaba credenciales o códigos pendientes utilizables | Se revocan tokens e invalidan códigos en la misma operación. Las sesiones web comprueban la versión de contraseña antes de emitir códigos |
| Media | MFA podía regenerarse al refrescar o abrir la página tras un error | Se conserva el reto, se limita el reenvío, se cuentan intentos, se comprueba expiración y se consume una sola vez |
| Media | MFA obligatorio con método NONE podía omitir la protección | La combinación falla de forma cerrada; los métodos no soportados no se convierten en NONE |
| Media | La activación concurrente de claves podía dejar varias activas | Un mutex persistente serializa generación, activación y publicación. La firma rechaza una configuración con varias claves activas |
| Media | El GET de logout invalidaba la sesión sin confirmar la acción | GET muestra confirmación; POST exige CSRF y conserva el estado codificado. Las URIs de salida se comparan exactamente |
| Media | Se asumía que Basic stateless eliminaba por sí solo el riesgo CSRF | La API Basic rechaza peticiones cross-site y escrituras con formatos de formulario. Las operaciones de sesión conservan CSRF |
| Media | Cualquier cliente autenticado podía consultar políticas de otra aplicación | El endpoint comprueba la aplicación de cliente y audiencia antes de devolver políticas |
| Media | La introspección y revocación no protegían de forma uniforme la autenticación y propiedad del token | Se autentica antes de consultar o ignorar el token, se limita la introspección a clientes confidenciales autorizados y se comprueba propiedad |
| Media | Las políticas adicionales quedaban cargadas al arrancar y su orden podía ser ambiguo | El servidor consulta la audiencia administrativa por petición y ordena patrones por especificidad; una regla sin roles deniega |
| Media | La biblioteca conservaba permisos cacheados después de recibir una lista vacía | Una respuesta vacía elimina los grants; las reglas son inmutables, el snapshot es coherente y las consultas concurrentes se serializan |
| Media | La biblioteca no verificaba la deserialización real y no permitía observar cambios después de construir la cadena | Se usa un record compatible con Jackson 3 y se añadió un modo con refresh por TTL, incluyendo cache de denegación tras fallos |
| Media | Los fallos de contraseña/MFA podían competir y los contadores permanecían agotados después de expirar un bloqueo | Se serializan modificaciones mediante la fila de usuario, se reinician contadores al expirar y se evita extender un bloqueo activo repetidamente |
| Media | Configuración local insegura y correo con prefix incompatible con el starter | Se exige configuración externa, no se activa local por defecto, cookies HttpOnly y SMTP `sendmail.smtp` con TLS obligatorio y validación de identidad |
| Media | Las tarjetas podían generarse con layouts excesivos o colisionar durante rotación | Se acotan dimensiones, tamaño y alphabet; la rotación se serializa por usuario |
| Baja | Comparaciones y parser Basic inconsistentes, inputs administrativos débiles y errores de integridad sin respuesta útil | Se valida Basic/form, URI y patterns; se acotan TTL y se devuelven errores 400/409 sin detalles SQL |
| Baja | `email_verified=true` se publicaba sin un flujo de verificación real | El claim pasa a false hasta que exista una verificación verificable |
| Baja | Headers de auditoría sin acotar y hashes construidos concatenando pepper | Se limita `appVersion`, se usa HMAC-SHA256 con secreto externo y se evita confiar directamente en X-Forwarded-For |
| Baja | Defaults de Lombok Builder se perdían, existía código muerto y el helper de contraseñas recibía secretos en argv | Se conservan los defaults, se limpian helpers e imports y ArgonTool solicita la contraseña de forma interactiva |
| Baja | Tooling y documentación no describían el proyecto real | Wrapper fijado y verificado, requisitos Java/Maven, recursos sin secretos de build, batching de lecturas JPA, scripts y guías actualizados |

## Dependencias

| Componente | Antes | Después |
| --- | --- | --- |
| Spring Boot | 4.0.5 | 4.0.8 |
| Spring Security | 7.0.4 | 7.0.7, gestionado por Boot |
| Spring Framework | 7.0.6 | 7.0.9, gestionado por Boot |
| Tomcat | 11.0.20 | 11.0.26, override del BOM |
| Jackson 3 | 3.1.0 | BOM 3.1.7 en ambos proyectos |
| Nimbus JOSE JWT | 10.9 | 10.10 |
| MariaDB Connector/J | 3.3.3 | 3.5.10 |
| MySQL Connector/J | 8.2.0 | Retirado: la aplicación configura el driver MariaDB |
| SendMail starter Boot 4 | 0.0.0 local | 0.1.0 publicada en Central |
| juniversalchardet | Coordenada antigua | Fork mantenido 2.5.0, mismo API utilizado |
| Bouncy Castle | Ausente para Argon2 | bcprov-jdk18on 1.86 |
| AWS SNS/CloudWatch, Gson y exec plugin | Dependencias sin uso | Retiradas |
| Maven Wrapper | Versión anterior del checkout | 3.9.16 con SHA-256 de distribución verificado |

Se mantuvo la rama de parches Boot 4.0 para limitar la migración; no se cambió a una nueva línea funcional. Las excepciones de Tomcat y Jackson se comprobaron frente a avisos del fabricante posteriores al BOM. Ver [avisos de Tomcat 11](https://tomcat.apache.org/security-11.html), [aviso de FasterXML corregido en 3.1.7](https://github.com/FasterXML/jackson-databind/security/advisories/GHSA-cxp5-3px4-pw24) y [avisos de Spring](https://spring.io/security/).

OSV detectó inicialmente **96 coincidencias paquete/aviso, con 95 identificadores diferentes**, sobre 179 coordenadas públicas. Son coincidencias del inventario, no 95 vulnerabilidades explotables demostradas. La aplicabilidad depende de las funciones y condiciones descritas en cada aviso; por ejemplo, varios avisos de Spring Security afectan a funciones que este proyecto no utiliza.

La consulta final verifica **130 coordenadas públicas del servidor y 34 de la biblioteca, sin coincidencias**. Incluye scopes de pruebas/provided presentes en los árboles. El namespace propio permanece excluido salvo el grupo SendMail, cuya publicación pública se verificó. Los plugins de build no forman parte de `dependency:tree`; sus herramientas están versionadas, pero este resultado no equivale a escanear todas sus transitivas.

Evidencias fechadas: [inventario inicial OSV](../audit/osv-before.json), [servidor final](../audit/osv-server-after.json), [biblioteca final](../audit/osv-library-after.json) y [SBOM CycloneDX](../audit/sbom-server.json). La consulta usa la [API pública de OSV](https://google.github.io/osv.dev/api/); debe repetirse en cada release.

## Validación

| Comprobación | Resultado |
| --- | --- |
| Suite del servidor, contexto Spring completo y H2 | 63 pruebas, cero fallos/errores/omitidas |
| Flujos HTTP, persistencia, revocación y concurrencia en MariaDB 11.8 aislada | 22 pruebas de integración, cero fallos/errores/omitidas; Hibernate `validate` sobre el esquema SQL |
| Biblioteca resource server | 15 pruebas, cero fallos/errores/omitidas |
| SpotBugs 4.10.4.1 + FindSecBugs 1.14.0 | Análisis completo, cero avisos de prioridad alta sin revisar |
| OSV servidor / biblioteca | 130 / 34 coordenadas públicas, cero coincidencias |
| Gitleaks 8.30.1, fuentes actuales de ambos proyectos | Cero coincidencias con los conjuntos y exclusiones indicados |
| Historial Git del servidor | 75 commits; dos falsos positivos en strings delimitadores PEM, sin claves reales en esas coincidencias |
| JavaScript de login, MFA, consentimiento y contraseña | Comprobación sintáctica con Node, páginas y headers comprobados por MockMvc |
| Construcción | JAR del servidor y biblioteca generados; SBOM JSON/XML validado por el plugin |
| Reproducibilidad del JAR | Mismo SHA-256 en build limpio e incremental, con fuentes y dependencias iguales |

Hay **78 pruebas diferentes** entre servidor y biblioteca. Las 22 pruebas de integración se ejecutan además sobre MariaDB; esa ejecución adicional no representa 22 casos distintos. La suite inicial del servidor solo tenía ocho pruebas de servicio con mocks. Durante la extracción del portal se añadieron las regresiones de Discovery y eliminación de clientes, y se verificaron las políticas de navegador con Chromium.

Las suites y el resultado de reconstrucción están resumidos en [test-summary.json](../audit/test-summary.json) y [reproducibility.json](../audit/reproducibility.json). El SBOM se genera fuera de `target/classes` para que el artefacto no dependa de un inventario residual de una ejecución anterior.

La regresión comprueba, entre otros comportamientos: cliente/redirect no confiables, state con caracteres especiales, S256 inválido, clientes públicos/confidenciales, código de uso único con dos threads, cifrado y autenticación de claves, una sola clave activa con dos threads, refresh reuse que confirma su revocación, duración absoluta, credenciales revocadas tras cambio de contraseña/consentimiento, ausencia de roles GLOBAL en tokens de aplicación, rechazo de refresh tokens por introspección HTTP, login y consentimiento completos, CSRF, logout y headers.

El test real de MariaDB detectó un error de concurrencia que la suite H2 no reprodujo; la corrección se validó después en ambos motores. El script usa una imagen fijada por digest y elimina exclusivamente el contenedor efímero que crea.

## Interpretación del análisis estático y de secretos

Los avisos estáticos de prioridad inferior incluyen mutabilidad de entidades/DTO, serialización de objetos, endpoints y entradas de servlet identificados como información de contexto, requisitos generales de throws y posibles redirects cuyos parámetros se validan en el flujo. No se han convertido automáticamente todos esos avisos en defectos ni se han ocultado categorías completas.

La única exclusión de seguridad del detector CSRF se restringe a los lambdas de las tres cadenas técnicas en `SecurityConfig`. La cadena web no se excluye; sus regresiones exigen rechazo sin CSRF. La API Basic tiene además protección frente a escrituras de formulario y uso cross-site, porque los navegadores pueden cachear credenciales Basic. Ver [exclusiones revisadas](../../config/spotbugs-exclude.xml) y [resumen automático](../audit/static-analysis-summary.json). Los XML completos permanecen en `target/spotbugsXml.xml`.

El escaneo de fuentes excluye `.git`, `.tmp`, `target` y el volcado privado `db/script.sql`. Esos materiales no se incorporan a Git ni al artefacto publicable. Gitleaks no demuestra que cualquier texto simple o cualquier archivo excluido carezca de secretos: la revisión manual local detectó y retiró los defaults inseguros de configuración. Las coincidencias históricas correspondían a código que reconoce marcadores PEM; no se reescribió el historial. Ver [resultado del servidor](../audit/gitleaks-server.json) y [biblioteca](../audit/gitleaks-library.json).

## Cambios de compatibilidad

- Configuración externa obligatoria, prefix de correo `sendmail.smtp`, issuer/orígenes estrictos y perfil local explícito.
- PKCE S256 obligatorio para clientes públicos; no se admiten grants/scopes no registrados ni plain.
- Introspección HTTP limitada a access tokens y clientes confidenciales autorizados; las integraciones no deben tratar un refresh token como bearer.
- Restricciones de administración y provisión para impedir mutaciones de identidades compartidas por administradores de aplicación.
- Una audiencia por cliente. Las configuraciones antiguas ambiguas fallan con `invalid_target`; no se eliminan sus datos automáticamente.
- Logout requiere confirmación y CSRF; no invalida una sesión mediante GET directo.
- Material criptográfico cifrado y credenciales nuevas almacenadas como digest. Un JAR anterior no puede usarlas sin una estrategia de rollback.
- Nuevo mutex SQL obligatorio para claves de firma. Bootstrap de aplicaciones, roles, clientes y administrador se conserva como operación de confianza.
- Para recoger cambios de políticas en resource servers sin reinicio se debe adoptar el nuevo overload; se conserva el overload estático para compatibilidad.

## Trabajo del entorno y límites de esta revisión

Antes de producción hay que aplicar la migración, actualizar el runtime Java (la máquina tenía 21.0.2), configurar y respaldar secretos, cifrar PEM antiguos y rotar credenciales que hayan quedado expuestas. El código ofrece una operación concreta para el cifrado; no se llamó contra la base real. La biblioteca modificada tampoco se ha publicado ni integrado en consumidores externos.

TLS público y de base de datos, configuración del proxy, protección compartida contra abuso, tamaño de JSON, HA/sesiones, backups y retención requieren datos del despliegue. El portal se ha extraído a `portal-admin` y se ha comprobado en Chromium con CSP y los permisos nuevos, tanto como bundle de producción como con Angular CLI y proxy. Las pruebas usan cuentas y base efímeras; el correo real y las tarjetas de cuentas de producción no se ejercitan. Ver la guía de operación para el montaje y registro del cliente.

Los listados completos antiguos se conservan por compatibilidad. Para volúmenes altos, usar los endpoints paginados, medir los planes de consulta y definir retención/limpieza de tokens, eventos e historial; se añadió batching de lecturas para reducir consultas repetidas. No se realizó una prueba de carga ni se certificó compatibilidad con MySQL.

Se trata de una implementación OAuth/OIDC propia con extensión de MFA y administración. No se ha ejecutado una batería de conformidad OpenID, una auditoría independiente ni un pentest del sistema desplegado. Elegir una política de licencias, release y CI corresponde al proyecto; el SBOM registra declaraciones de componentes y los scripts proporcionan comprobaciones concretas. Estos límites impiden afirmar que cualquier bug o vulnerabilidad futura esté descartado.
