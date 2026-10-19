# Avance MFA-02: passkeys, evidencia MFA y recuperación limitada

Fecha: **18 de octubre de 2026**. Estado: **MFA-02 completada; aceptación local verificada por fases**.

La [guía WebAuthn](../WEBAUTHN.md) documenta configuración y uso; el
[ADR 0016](../adr/0016-passkeys-interactivas-y-recuperacion.md) fija persistencia, sesiones y recuperación.

## Entrega

- Alta, autenticación, listado y retirada de passkeys en el issuer, con entrada desde el
  autoservicio de portal-admin. Configuración explícita de RP ID, orígenes HTTPS y cuotas;
  desactivado por defecto. No se añade otro grant OAuth ni otro formato de ID token.
- Credenciales SQL de propietario obligatorio, user handle estable por identidad/RP,
  clave pública, contador y flags de backup. Retos aleatorios de un uso ligados a propósito,
  navegador, sesión OP, transacción, época, política y momento de contraseña.
- CSRF, límites HTTP, presupuesto persistente de opciones e intentos, bloqueo por usuario,
  verificación en copia de credencial y consumo atómico. Los errores de persistencia revierten
  la operación. Errores de entrada y firma se rechazan sin publicar la respuesta recibida.
- Evidencia real de factor en navegador, sesión OP, código y concesión; AMR propio WebAuthn,
  UV, credencial, política e instante. Refresh conserva la evidencia. SSO reutiliza solo pruebas
  vigentes; `prompt=none` nunca abre interacción y una nueva contraseña limpia los gates previos.
- Registro y gestión requieren contraseña reciente y el factor existente reciente; para cuentas
  WEBAUTHN, prueba de llave activa y UV. Se comprueban también bloqueo y caducidad de contraseña
  del cliente de autenticación. El método global WEBAUTHN impide degradación por cliente.
- Contingencia con contraseña reciente y respaldo de un uso: habilita solo re-enrolamiento con
  UV durante cinco minutos. No satisface MFA ni emite tokens. Sustituye todas las llaves del RP,
  invalida los respaldos y revoca las sesiones. La nueva llave exige login posterior completo.
- Alta/retirada emplean revocación global y aviso mediante el outbox existente. La última llave
  exigida no se retira sin sustitución. No hay downgrade por reposición administrativa de tarjeta.
- En navegador: serialización de bytes WebAuthn, cancelación, errores accesibles, limpieza de
  entradas, continuación del mismo origen y ausencia de secretos en almacenamiento del navegador.

## Validación

La [evidencia coordinada](../audit/identity-action-mfa02-results-2026-10-18.json), el
[registro de fases](../audit/identity-action-mfa02-validation-stages-2026-10-18.json), los
[resultados oficiales locales](../audit/identity-action-mfa02-official-2026-10-18.json), el
[contraste de fuentes](../audit/identity-action-mfa02-changes-2026-10-18.json) y la
[batería nativa](../audit/identity-action-mfa02-passkeys-2026-10-18.json) conservan la trazabilidad.

| Control | Resultado |
| --- | --- |
| Controles coordinados | **29 aprobados por fases**, informes completos |
| Java clean verify | **683 pruebas**, sin fallos, errores u omisiones |
| MariaDB, esquema canónico con validate | **346 pruebas**, sin fallos, errores u omisiones |
| Biblioteca / scripts / RP Python / portal unitario | **16 / 25 / 14 / 62 aprobadas** |
| Chromium estándar | **95 aprobadas**: 29 backend, 36 portal simulado, 15 + 15 portal real |
| Chromium WebAuthn HTTPS | **6 aprobadas**, tres por formato OPAQUE/JWT, CTAP2 virtual |
| Interoperabilidad independiente | **70 escenarios**, OPAQUE y JWT |
| Basic/Config oficial local | **72 módulos**: 48 aprobados, 8 avisos, 8 revisiones y 8 omisiones; 0 fallos |
| JaCoCo | **96.628% líneas / 90.429% ramas**, umbrales 90/90 |
| SpotBugs/FindSecBugs | Completo: **295 avisos**, 0 P1, 87 P2 y 208 P3 |
| Dependencias y secretos | OSV Maven/PyPI, npm completo/runtime y Gitleaks de los tres proyectos aprobados |

Se añaden **122 casos Java** respecto a MFA-01, incluidos 49 flujos de integración nativa.
Se comprueban propietario/origen/RP, retos consumidos, caducados y trasladados, UP/UV,
contador cero, regresión de contador, sincronización, concurrencia, recencia, política,
época, recuperación, CSRF, entradas inválidas y datos persistidos corruptos. Las pruebas
OPAQUE/JWT de usuarios MFA verifican también `max_age=0` y el error de autorización silenciosa.
No se rebajan umbrales ni se introducen exclusiones. Las omisiones por modo del portal se
conservan y no se suman como aprobadas. No se repiten aquí los ensayos históricos de marca/contexto
anidado de REC-05, ni se presentan como aceptación de estas nuevas páginas.

La ejecución inicial aprueba 27/29 controles: una prueba de reintento dependía de la disponibilidad
temporal del evento y el esquema situaba dos campos nuevos en clientes en vez de usuarios.
Se fuerza explícitamente la disponibilidad en el test y se corrige el esquema; se elimina además
una columna de factor de correo sin correspondencia en Client. Los errores de validación se
tratan genéricamente, sin registrar los valores rechazados de credenciales.
La segunda ejecución aprueba 28/29: los dos casos MariaDB comparaban un DATETIME UTC mediante
un Timestamp JDBC interpretado en la zona local. La lectura final usa el Instant de JPA y admite
solo la precisión de un microsegundo del esquema. No se cambia la persistencia de producción.
Se retiran guardas redundantes de valores declarados no nulos por la biblioteca y se repiten
clean verify, análisis estático/gate y toda la matriz MariaDB sobre las fuentes finales. El portal
repite formato, tipos, lint, unitarios y build tras añadir el método al selector de solo lectura. El registro
conserva los resultados originales y el cambio acotado a cuatro archivos; los otros 503 inputs no varían.

El colector rechaza además una candidata con informes incompletos: el launcher nativo borraba
`consumer-observations.json` de la batería estándar. Se aísla esa limpieza por modo y se repiten
29 escenarios estándar y seis nativos. Un hash antes/después confirma que ambas ejecuciones
nativas conservan intacta la evidencia independiente. La aceptación agregada solo se publica
cuando el informe existe y satisface sus propios requisitos.

Los avisos P1 siguen en cero. Se corrigen las lecturas nulas y las copias de Options. Los avisos
informativos de endpoints, parámetros y comprobación de validez de sesión se revisan como tales;
la referencia de servicio inyectada en AuthController no expone colecciones o credenciales al
llamante, y la conversión de métodos ya usa Locale.ROOT y valores canónicos. Estos avisos y los
previos se conservan, sin supresiones; el gate no afirma ausencia universal de defectos.

Se cotejan **507 fuentes**: **20 nuevas, 42 modificadas y 0 eliminadas** frente
a MFA-01. Las fuentes de auth-rs-lib permanecen iguales. Los hashes finales coinciden con la entrega.
Logs, XML, inventarios y candidatas fallidas se conservan en `.tmp/mfa02-delivery-2026-10-18/`.
Los avisos de cambio de factor usan SMTP simulado, sin recepción en un buzón real.

## Comparación con OpenID Connect

WebAuthn autentica al usuario antes de la emisión. El perfil OIDC continúa siendo Basic/Config,
code/query, ID token firmado y las extensiones existentes. La política OPAQUE/JWT se aplica al
access token por cliente → aplicación → global. Se conserva `auth_time` y el método se expresa
como AMR privado con namespace, sin fabricar un ACR o afirmar biometría/hardware por observar UV.

La batería oficial local usa sus identidades de ensayo; los usuarios con MFA y las passkeys se
comprueban adicionalmente en integración y navegador. Ninguna de esas ejecuciones constituye
certificación OpenID, WebAuthn o FIDO. El [análisis OIDC](OIDC_ANALISIS_2026-10-16.md) compara
capacidades estándar, diferencias y ampliaciones del producto.

El plan queda en **19 completadas, 1 en curso y 29 pendientes**. El siguiente incremento de
implementación es **MFA-03**; BAS-03/G1 conservan su aceptación registrada.

## Pendiente y límites

MFA-03 vinculará la prueba reciente a operaciones privilegiadas y sus parámetros. Esta entrega
protege la gestión de credenciales y la emisión de respaldos, pero no implementa ese contrato
general de step-up. MFA-04 conserva la matriz ampliada de aceptación.

El navegador usa un autenticador virtual CTAP2 con UV, no llaves físicas ni PIN/biometría reales.
La pérdida de todas las llaves y respaldos requiere un procedimiento operativo posterior. No se
verifican SMTP real, proxy/staging, HA, BFF productivo, SDK final ni la ejecución de workflows de
forja en este incremento. BAS-03/G1 mantienen su estado registrado.
