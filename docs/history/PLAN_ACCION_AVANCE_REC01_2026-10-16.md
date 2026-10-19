# Avance REC-01: notificaciones seguras de identidad

Fecha: **16 de octubre de 2026**. Estado: **REC-01 completada; 28 controles finales aprobados**.

El [ADR 0011](../adr/0011-notificaciones-seguras-de-identidad.md) fija el contrato y la
[guía de configuración](../IDENTITY_NOTIFICATIONS.md) explica garantías y operación.

## Cambios

- MFA por correo y avisos de bloqueo usan la outbox transaccional. Se elimina el envío SMTP
  de autenticación y de las transacciones de bloqueo.
- Se corrige el fallo de `MailNotifier`: ignoraba los resultados negativos de SendMail.
  Aceptación, rechazo permanente, indisponibilidad y validación tienen resultados explícitos.
- Mensajes pendientes cifrados con AES-256-GCM y contexto ligado al evento; cifrado compartido
  sin duplicar implementación con claves de firma. El payload se vacía al terminar.
- Reto de correo persistente con HMAC, propósito, propietario, destinatario resumido, epoch,
  expiración absoluta, cinco intentos y consumo serializado. La sesión guarda el identificador.
- Cada intento revalida el reto; consumo, cancelación, caducidad o cambio de identidad suprimen
  el envío pendiente. Reenvío y limpieza de sesión cancelan el identificador anterior.
- Avisos de bloqueo deduplicados y con contacto vigente. Se simplifica el transportador a un
  destinatario, sin parsing alternativo, tracking, recibos ni sobrecargas sin uso.
- El worker reutilizable se configura ahora en `identity.outbox`; destinos OIDC siguen separados.
  Se preservan OPAQUE/JWT, grants offline y Back-Channel Logout.
- Los textos de MFA confirman la solicitud de envío, sin afirmar que SMTP haya entregado el código.

## Validación

Las [evidencias coordinadas](../audit/identity-action-rec01-results-2026-10-16.json),
los [resultados oficiales locales](../audit/identity-action-rec01-official-2026-10-16.json)
y la [comprobación del texto empaquetado](../audit/identity-action-rec01-static-2026-10-16.json)
conservan los resultados y sus límites.

| Control | Resultado |
| --- | --- |
| Runner completo | **28 controles aprobados**, `verification_passed=true`, informes completos |
| Java `clean verify` | **420 pruebas**, 0 fallos, errores u omisiones |
| MariaDB efímera, esquema canónico con `validate` | **229 pruebas**, 0 fallos, errores u omisiones |
| Nuevas regresiones | **33**: 28 de persistencia/API, 4 de transporte/cifrado/lifecycle y 1 con Tomcat real; las 28 primeras se repiten en MariaDB |
| Scripts / biblioteca / portal unitario / RP Python | **24 / 16 / 43 / 14 pruebas aprobadas** |
| Interoperabilidad independiente | **35 + 35 escenarios aprobados**, OPAQUE/JWT |
| Chromium | **79 aprobadas**: 19 backend/consumidor, 32 portal simulado y 14 + 14 portal real; exclusiones por modo conservadas |
| Suite oficial local Basic/Config | **72 módulos**: 48 `PASSED`, 8 `WARNING`, 8 `REVIEW`, 8 `SKIPPED`; 0 fallos |
| JaCoCo | **95,990% líneas / 91,021% ramas**, gates 90/90 sin nuevas exclusiones |
| SpotBugs/FindSecBugs | Análisis completo, **264 avisos: 0 P1, 87 P2 y 177 P3**; gate aprobado, sin nuevas exclusiones |
| Dependencias y secretos | OSV Maven/PyPI, npm completo y runtime, y Gitleaks en los tres repositorios aprobados |
| Texto MFA | Estructura HTML idéntica, recurso empaquetado idéntico a fuente, **286 archivos de clases y JaCoCo sin cambios** |

Las regresiones comprueban rollback, rechazo de payload manipulado o intercambiado, borrado
terminal, consumo único concurrente, cinco intentos persistentes, expiración y cancelación antes
de cada reintento, identidad/dirección/epoch, reenvío y limpieza de sesión. SMTP se simula para
probar aceptación con cleanup fallido, rechazo permanente, indisponibilidad y límites de reintento.
Un envío bloqueado permite consumir el reto desde otra transacción, demostrando que SMTP no
mantiene el bloqueo SQL. El test con Tomcat comprueba retirada, sustitución e invalidación reales.

## Trazabilidad

El primer runner completo aprobó 25 de 28 controles. MariaDB y la suite oficial no pudieron
arrancar porque Docker estaba detenido. Interoperabilidad detectó un error de codificación
introducido al editar: el selector «Cerrar sesión» quedó mal decodificado. También se revisaron
y corrigieron los textos afectados del servicio MFA. Se restauró el lanzador de interoperabilidad
al hash exacto de SES-05 y se comprobó UTF-8 en todas las fuentes modificadas.

Ese intento permanece en `.tmp/rec01-verified-final.log` y `.tmp/rec01-first-checks.json`;
su nombre no lo convierte en aceptación. Docker se arrancó y se repitió el runner completo desde
`clean`, sin sustituir estados fallidos ni usar coberturas acumuladas. El log de la nueva pasada
es `.tmp/rec01-verified-complete.log`.

La pasada definitiva aprueba los 28 controles con Docker disponible y el selector correcto.
El archivo privado `.tmp/rec01-delivery-2026-10-16/` conserva log, checks e informes. El inventario
final registra **450 fuentes**, todas cotejadas con sus hashes: **9 nuevas, 23 modificadas y
ninguna eliminada** frente a SES-05. Las fuentes de biblioteca y portal coinciden con SES-05.

Después del runner se ajustaron exclusivamente dos líneas de texto de `mfa.html`. Se comprobó
que su estructura HTML y atributos no cambiaban y se ejecutaron los objetivos de
recursos y empaquetado. El JAR contiene el recurso exacto y sus 286 archivos de clases, así
como el informe JaCoCo, conservan sus hashes. Esta comprobación está separada de la pasada
completa; no se repitieron pruebas de protocolo por un cambio de texto ni se alteraron sus estados.

Los avisos estáticos pendientes no se presentan como corregidos por superar el gate.
Las revisiones visuales y omisiones oficiales mantienen los motivos detallados en OID-03.

## Límites

La garantía SMTP es al menos una vez, con expiración y estado comprobados antes del handoff;
no puede retirarse un correo ya aceptado por el proveedor. Los timeouts SMTP no equivalen a
una aceptación multiinstancia. No se ha enviado correo real ni validado entrega al buzón.

REC-02 y REC-03 mantienen verificación de correo y recuperación pendientes. BAS-03/G1 conservan
la ejecución en la forja real; no se ha solicitado certificación ni desplegado staging.

El [backlog](../plan/identity-action-backlog-2026-10-15.json) queda con **13 tareas completadas,
1 en curso y 35 pendientes**. El siguiente incremento es **REC-02: verificación del correo
actual con evidencia real**. `email_verified` sigue siendo false hasta implementar ese contrato.
