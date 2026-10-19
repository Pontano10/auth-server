# Avance MFA-01: motor WebAuthn y contrato de factores

Fecha: **18 de octubre de 2026**. Estado: **MFA-01 completada; aceptación local verificada**.

El [ADR 0015](../adr/0015-webauthn-y-contrato-de-factores.md) selecciona WebAuthn4J Core
0.31.11.RELEASE. La [guía](../WEBAUTHN.md) distingue el motor entregado de las obligaciones
transaccionales, de sesión y de navegador que se implementarán en MFA-02.

## Entrega

- Catálogo central de factores, capacidades y AMR utilizado por MFA y recencia. WebAuthn
  figura preparado, todavía no aceptado como prueba de una autenticación interactiva.
- Verificador especializado de registro y assertions con RP ID/orígenes estrictos, reto
  esperado, propiedad, firma, algoritmos ES256/RS256, UP/UV y política por operación.
- Credenciales sincronizadas, contador cero, comprobación de BE/BS y rechazo de regresión.
  Attestation none, sin inferir hardware, biometría ni un ACR por observar UV.
- Protección de entrada JSON, rechazo de campos duplicados, IDs inconsistentes y respuestas
  incompletas, con error genérico. Se evita la excepción nula del parser ante un response ausente.
- Alineación Jackson 3.2.3 / annotations 2.22 y dependencia WebAuthn4J fijada; no se activa
  ninguna cadena de filtros o persistencia paralela a la sesión OP actual.

## Validación

La [evidencia coordinada](../audit/identity-action-mfa01-results-2026-10-18.json), los
[resultados oficiales locales](../audit/identity-action-mfa01-official-2026-10-18.json) y el
[contraste de fuentes](../audit/identity-action-mfa01-changes-2026-10-18.json) identifican la aceptación.

La ejecución completa inicial termina con código 1 por Docker parado y tres archivos del
portal con finales CRLF rechazados por Prettier. Se inicia Docker y se normalizan únicamente
los finales de línea; el manifiesto conserva exactamente los mismos valores JSON y no cambia
la lógica. Se añade .gitattributes al portal para mantener LF en futuros checkouts, conservando
CRLF para scripts bat/cmd. Se repiten únicamente los controles afectados.
El [registro de fases](../audit/identity-action-mfa01-validation-stages-2026-10-18.json) conserva los controles
originales y los reintentos. Los 28 controles compuestos quedan aprobados; no se presenta
el primer runner como una invocación aprobada con código 0.

| Control | Resultado |
| --- | --- |
| Controles coordinados | **28 aprobados en fases**, informes completos |
| Java clean verify | **561 pruebas**, sin fallos, errores u omisiones |
| MariaDB, esquema canónico con validate | **297 pruebas**, sin fallos, errores u omisiones |
| Biblioteca / scripts / RP Python / portal unitario | **16 / 24 / 14 / 62 aprobadas** |
| Chromium, batería estándar | **95 aprobadas**: 29 backend, 36 portal simulado, 15 + 15 portal real |
| Interoperabilidad independiente | **70 escenarios**, OPAQUE y JWT |
| Basic/Config oficial local | **72 módulos**: 48 aprobados, 8 avisos, 8 revisiones y 8 omisiones; 0 fallos |
| JaCoCo | **96,554% líneas / 90,605% ramas**, umbrales 90/90 |
| SpotBugs/FindSecBugs | Completo: **283 avisos**, 0 P1, 88 P2 y 195 P3 |
| Dependencias y secretos | OSV Maven/PyPI, npm completo/runtime y Gitleaks de los tres proyectos aprobados |

Se añaden **35 pruebas** del catálogo, política y verificador, con firmas EC y RSA. No se
modifican umbrales ni exclusiones. Las omisiones de navegador por modo se conservan y no
se suman como aprobadas. Los avisos nuevos de la primera candidata se corrigen
antes de la ejecución final; el gate estático no acredita resolver todos los avisos previos.
El análisis OSV del servidor consulta **135 coordenadas**, sin advisories identificados en esa fecha;
no garantiza ausencia de vulnerabilidades desconocidas. Los dos flujos personalizados de
REC-05 son evidencia histórica y no se cuentan como ejecutados nuevamente en este incremento.

Se cotejan **487 fuentes**, con **6 nuevas, 8 modificadas y 1 eliminada** frente a REC-05.
Las cuatro modificaciones de este incremento son POM, catálogo de conformidad, MfaController
y recencia, junto a seis altas Java. Los otros cuatro cambios y la eliminación ya existían:
POM de auth-rs-lib, manifiestos npm del portal, audit_dependencies.py y application-aws.yml.
La ejecución valida el estado actual completo; esos cambios previos no se atribuyen a MFA-01.
La normalización CRLF a LF del portal y su .gitattributes sí se corrigen durante este incremento.

Los hashes de la fase final coinciden con las fuentes entregadas; el registro conserva además
la transición CRLF a LF del manifiesto entre fases. Los otros inputs inventariados no cambian.
Logs, XML, árbol de dependencias y
candidatas previas se conservan en `.tmp/mfa01-delivery-2026-10-18/`. No se presentan capturas
ni ensayos de autenticadores físicos como si se hubieran realizado.


## Trazabilidad y fronteras

Los logs iniciales conservan los errores de compilación del adaptador de ensayo, el
NoSuchMethodError de Jackson y la respuesta incompleta que escapaba como NullPointerException.
La corrección mantiene las aserciones y añade comprobaciones del envelope y su credential ID.
La primera candidata completa clean verify, pero su análisis estático señala seis accesos
potencialmente nulos y una expresión regular marcada como ReDOS. La aceptación se interrumpe
para corregirlos: se conservan los logs, el XML y el inventario con hashes de esa candidata por separado.
Se usan valores locales comprobados, tratamiento explícito del crossOrigin opcional y una
validación lineal del RP ID. Una segunda candidata detecta un nullcheck redundante añadido
durante la corrección; también se retira antes del cierre. La aceptación final se ejecuta
de nuevo desde clean verify.
El ensayo de firmas utiliza claves JCA propias del autenticador de prueba; no simula el motor.

No se publican endpoints ni UI de passkeys, ni se afirma consumo único/caducidad persistida
de retos desde el motor. La biblioteca actualiza el CredentialRecord de trabajo al verificar;
MFA-02 persistirá contador/flags junto a la aceptación atómica del contexto y del reto.
El catálogo no permite fabricar evidencia WebAuthn ni satisface por sí solo recencia.

Los hallazgos MFA de la revisión externa del 17-10 se recogen en el contrato: SSO reutilizable
con evidencia vigente, prompt=none sin interacción y pruebas de usuarios con MFA. No se dan
por corregidos en MFA-01. Los demás hallazgos externos conservan revalidación separada; este
incremento no es una nueva auditoría exhaustiva de privilegios, proxies, provisioning o HA.

La compatibilidad con autenticadores físicos, PIN/biometría y plataformas requiere aceptación
propia. Los resultados locales no constituyen certificación FIDO/WebAuthn u OpenID, aceptación
SMTP real, staging/proxy o aprobación de release. BAS-03/G1 conservan su estado registrado:
este incremento no audita la ejecución de los workflows añadidos recientemente por el usuario.

Siguiente incremento: **MFA-02**, persistencia y ceremonias de alta/autenticación con passkeys.

El plan queda en **18 completadas, 1 en curso y 30 pendientes**. Siguiente implementación: **MFA-02**.
