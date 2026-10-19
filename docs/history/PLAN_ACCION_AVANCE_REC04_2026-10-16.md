# Avance REC-04: recuperación de factores

Fecha: **16 de octubre de 2026**. Estado: **REC-04 completada; 28 controles finales aprobados**.

El [ADR 0014](../adr/0014-recuperacion-de-factores.md) define el contrato y la
[guía funcional](../FACTOR_RECOVERY.md) describe API, configuración, uso y procedimiento externo.

## Entrega

- Lotes de códigos de respaldo de 128 bits, con propósito/HMAC por usuario/lote/id, caducidad
  absoluta, consumo persistido de un uso y regeneración que invalida códigos y solicitudes previos.
- Emisión y reposición propias tras contraseña/MFA recientes, desde el grant persistido. Un
  refresh reciente o rol aislado no reemplazan esa prueba. El estado nunca devuelve secretos.
- Alternativa en el paso MFA, dentro de una transacción que ya acreditó la contraseña. CSRF,
  body-only, limitación por origen y presupuesto persistido de cinco fallos/quince minutos.
- Reposición de tarjeta y del factor por correo con revocación común, incluidos grants offline,
  invalidación de respaldos y conservación de MFA, contraseña, roles y consentimiento.
- Recuperación administrativa con solicitante y aprobador superadministradores distintos del
  titular, recencia/MFA, referencia de evidencia, destino fijo y aprobación de un uso en quince
  minutos. Revalida permiso/épocas/habilitación; el portal exige revisar antes de aprobar.
- Edición/provisioning no cambia factores existentes. La generación inicial bloquea y verifica
  ausencia de tarjeta/factor de correo; el contador de versión agotado no reinicia versiones.
- El uso real de OTP MFA deja evidencia persistida de factor por correo, también si lo impone
  solo un cliente. Cambiar esa dirección exige prueba del titular o doble aprobación.
- Avisos cifrados sin credenciales. El incidente por cambio de factor de correo avisa al destino
  anterior verificado durante una hora; la dirección nueva no hereda `email_verified`.
- Portal con respaldo propio, reposición, revisión administrativa y borrado de secretos/cambios
  de identidad. Los DTO de tarjetas y lotes redactan su representación de texto.

## Validación

La [evidencia coordinada](../audit/identity-action-rec04-results-2026-10-16.json), los
[resultados oficiales locales](../audit/identity-action-rec04-official-2026-10-16.json) y el
[contraste de fuentes](../audit/identity-action-rec04-changes-2026-10-16.json) identifican esta pasada.

| Control | Resultado |
| --- | --- |
| Controles coordinados | **28 aprobados**; 27 en la pasada completa y navegador simulado repetido por fallo de transporte, sin cambios de fuentes |
| Java `clean verify` | **525 pruebas**, sin fallos, errores u omisiones |
| MariaDB, esquema canónico con `validate` | **297 pruebas**, sin fallos, errores u omisiones |
| Nuevas regresiones Java | **31**, de ellas 26 de recuperación repetidas en MariaDB |
| Biblioteca / scripts / RP Python / portal unitario | **16 / 24 / 14 / 56 aprobadas** |
| Chromium | **87 aprobadas**: 23 backend, 34 portal simulado, 15 + 15 portal real; exclusiones por modo conservadas |
| Interoperabilidad independiente | **70 escenarios**, OPAQUE y JWT |
| Basic/Config oficial local | **72 módulos**: 48 aprobados, 8 avisos, 8 revisiones y 8 omisiones; 0 fallos |
| JaCoCo | **96,484% líneas / 90,617% ramas**, umbrales 90/90 sin nuevas exclusiones |
| SpotBugs/FindSecBugs | Completo: **283 avisos**, 0 P1, 88 P2 y 195 P3 |
| Dependencias y secretos | OSV Maven/PyPI, npm completo/runtime y Gitleaks de los tres proyectos aprobados |

Superar el gate estático no equivale a corregir todos los avisos. Se conservan sus resultados y
la revisión de los avisos nuevos sin añadir exclusiones ni rebajar el umbral. Frente a REC-03,
los diez avisos adicionales son siete detecciones de endpoints, la lectura de query usada para
rechazar ese transporte y dos comparaciones sin distinción de mayúsculas de nombres de método.
Estas últimas reconocen defensivamente el factor de correo; las entradas administrativas admiten
solo los dos nombres ASCII validados. No se comparan credenciales, digests ni permisos así. La lista del DTO de respaldos se copia al construir y consultar la respuesta;
se corrigen los avisos de encapsulación detectados en la primera pasada, sin exclusiones.
Las pruebas de correo simulan SMTP y no acreditan recepción en un buzón real.

La pasada completa devolvió 1 por `net::ERR_NO_BUFFER_SPACE` al cargar el login del portal
simulado, antes de ejecutar la comprobación de state. Conserva sus 27 aprobaciones y el informe
fallido. La suite simulada completa se repite: 34 casos aprobados, sin modificar fuentes,
aserciones ni `retries=0`. El catálogo coordinado identifica expresamente esa repetición;
no se presenta el comando inicial como una ejecución sin fallos.


Las regresiones comprueban OPAQUE/JWT, propósito/usuario/expiración, protección de datos,
consumo concurrente, regeneración concurrente, doble aprobación, replay, falta de factores,
recencia, permisos, épocas, direcciones, revocación e aislamiento de identidades. Los casos de
correo incluyen MFA impuesto solo por cliente y la nueva dirección sin verificación heredada.

## Trazabilidad

Las iteraciones de `.tmp/rec04-*.log` conservan fallos y sus correcciones sin convertirse en
aceptación. Las pruebas antiguas de edición/provisioning se actualizan para preservar factores
existentes y comprobar el rechazo de cambios, en lugar de mantener la antigua desactivación.

La primera carrera de aprobación exigía siempre 403 en la segunda respuesta. H2 agotó su
espera SQL mientras se generaban hashes de la tarjeta y devolvió 503 controlado. La prueba
exige exactamente una aprobación, una sola versión nueva y rechazo controlado 403/503 para
la otra; no acepta dos emisiones ni errores 500. MariaDB repite esta carrera con sus propios
plazos. Una respuesta perdida requiere comprobar estado y no suponer que no hubo commit.

La revisión adicional reproduce en `.tmp/rec04-case-red.log` una clasificación incorrecta de
`email_code`, admitido por el login pero no reconocido como factor de correo. La comprobación
usa ahora la misma semántica sin distinguir mayúsculas y una regresión protege la edición y
el alta de tarjeta. Las altas/ediciones REST validan métodos admitidos como el provisioning.
Los avisos nuevos de encapsulación del DTO de respaldos se corrigen con copia inmutable al
construir y consultar. La candidata previa conserva su log, sin convertirse en aceptación
final; la pasada definitiva repite los controles desde clean con todas estas correcciones.

La candidata también detecta dos límites del propio laboratorio: el contrato del portal no
reconocía el controlador nuevo ni mappings con `path`/`consumes`, y su regex omitía métodos
con tipos genéricos inline. Se usa el AST de TypeScript y se incluyen los controladores del
prefijo administrativo, sin omitir llamadas no analizables. La batería ampliada de navegador
agotaba los 20 logins/minuto del loopback compartido: el helper pauta sus logins a 12/minuto,
reserva margen para pruebas negativas y amplía el timeout del caso. No se cambia el límite
real ni se introduce una excepción de autenticación para pruebas.

La segunda candidata aprobó todas las pruebas funcionales, pero el control de formato detectó
un método del servicio del portal. Se aplica Prettier y se conserva el log y los 28 resultados
de esa candidata con su fallo; la aceptación final vuelve a ejecutar el runner completo desde
clean después de la corrección. No se transforma ese fallo en una aprobación por edición del informe.

## Límites y siguiente incremento

Las dos identidades técnicas no acreditan dos personas independientes ni identidad civil.
El expediente y la entrega de tarjeta requieren un procedimiento externo y operadores reales.
El transporte SMTP está simulado. HA, alertado, BFF/SDK, staging y la forja real conservan sus
aceptaciones. No hay certificación OpenID por ejecutar localmente la suite oficial.

La recuperación no desactiva MFA ni afirma resistencia al phishing. Passkeys, alta ampliada
sobre identidades existentes y step-up conservan MFA-01/MFA-02/MFA-03. REC-05 continúa con
UX ampliada y aceptación de recuperación. JWT local y cachés conservan sus ventanas.

La evidencia consolidada está en `.tmp/rec04-verified-final.log`: pasada completa desde clean
y repetición acotada del navegador simulado sobre las mismas fuentes. El archivo privado
`.tmp/rec04-delivery-2026-10-16/` conserva los informes. Se cotejan **480 fuentes**:
**15 nuevas, 37 modificadas y ninguna eliminada** frente a REC-03.
La biblioteca permanece sin cambios de fuente. No se modifica código después de esta pasada;
las ediciones finales corresponden a documentación y evidencias.

El plan queda en **16 completadas, 1 en curso y 32 pendientes**. Siguiente incremento: **REC-05**.
BAS-03 y G1 conservan sus condiciones de ejecución externa pendientes.
