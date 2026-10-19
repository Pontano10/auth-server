# Avance SES-05: outbox transaccional y Back-Channel Logout

Fecha: **16 de octubre de 2026**. Estado: **SES-05 completada; 28 controles finales aprobados**.

El [ADR 0010](../adr/0010-outbox-y-backchannel-logout.md) fija el contrato y la
[guía de configuración](../BACKCHANNEL_LOGOUT.md) permite registrar un RP y operar la entrega.
El [análisis OIDC](OIDC_ANALISIS_2026-10-16.md) compara protocolo, ampliaciones y límites.

## Cambios

- Outbox persistente reutilizable mediante `OutboxHandler`. La revocación local y el evento
  se confirman o revierten juntos. La clave única por tipo/binding impide encolar el mismo cierre dos veces.
- Reclamación atómica de entregas con lease, recuperación de workers interrumpidos y comprobación
  de su identificador al finalizar. El POST se hace fuera de las transacciones SQL.
- Reintentos limitados con backoff para red/408/429/5xx. Los demás resultados son terminales.
  Estado `DEAD`, auditoría `OUTBOX_DEAD` y señal ERROR sin tokens, URL, sujeto ni cuerpo de respuesta.
- `sid` opaco distinto por cliente/sesión OP, estable en sus ID Tokens y renovaciones.
  Logout Token firmado con `typ=logout+jwt`, issuer, audiencia, sujeto, sid, tiempos, jti y evento;
  sin nonce. Cada JWT recién emitido tiene un `jti` nuevo; la identidad del evento sigue en la outbox.
- Discovery anuncia Back-Channel Logout y soporte de sesión. Registro administrativo de URI
  y exigencia de sid, con aliases de metadata OIDC; alta, edición y retirada desde el portal.
- Destinos limitados a orígenes HTTPS e IP del operador. Conexión a IP autorizadas con nombre y
  certificado TLS verificados, sin DNS ambiente, proxy, cookies ni redirects. No se lee el cuerpo;
  límite absoluto de 45 segundos, conservado durante el cierre del worker.
- Cierre común de bindings desde logout ordinario, revocación explícita y reautenticación de
  una sesión caducada. Se mantiene el contrato offline y la resolución OPAQUE/JWT existente.
- RP Python independiente con validación joserfc, cierre por sid/sub, duplicados idempotentes
  y simulación privada de 503. El manifiesto y recolector exigen los cuatro escenarios nuevos
  en ambos formatos y observaciones de recepción, cierre, duplicado e indisponibilidad.

## Validación

Las [evidencias coordinadas](../audit/identity-action-ses05-results-2026-10-16.json) conservan
los resultados y el inventario de fuentes. Los [resultados oficiales locales](../audit/identity-action-ses05-official-2026-10-16.json)
se guardan por separado, con sus avisos, revisiones y omisiones.

| Control | Resultado confirmado |
| --- | --- |
| Runner completo | **28 controles aprobados**, `verification_passed=true`, informes completos |
| Java `clean verify` | **387 pruebas**, 0 fallos, errores u omisiones |
| MariaDB efímera, esquema canónico con `validate` | **201 pruebas**, 0 fallos, errores u omisiones |
| Regresiones nuevas | **34 Java**: 24 de persistencia/API, 3 de transporte HTTPS, 5 de configuración y 2 del dispatcher; las 24 de persistencia se repiten en MariaDB |
| Scripts / biblioteca / portal unitario / RP Python | **24 / 16 / 43 / 14 pruebas aprobadas** |
| Interoperabilidad independiente | **35 + 35 escenarios aprobados**, OPAQUE/JWT, con cuatro escenarios nuevos por formato |
| Chromium | **79 aprobadas**: 19 backend/consumidor, 32 portal simulado y 14 + 14 portal real; exclusiones por modo conservadas |
| Suite oficial local Basic/Config | **72 módulos**: 48 `PASSED`, 8 `WARNING`, 8 `REVIEW`, 8 `SKIPPED`; 0 fallos, sin certificación solicitada |
| JaCoCo | **95,273% líneas / 90,565% ramas**, gates 90/90 sin nuevas exclusiones |
| SpotBugs/FindSecBugs | Análisis completo, **264 avisos: 0 P1, 86 P2 y 178 P3**; gate aprobado, sin nuevas exclusiones |
| Dependencias y secretos | OSV Maven/PyPI, npm completo y runtime, y Gitleaks en los tres repositorios aprobados |

La suite oficial vuelve a comprobar Basic/Config; la aceptación de Back-Channel Logout procede
de las regresiones de producto y del RP independiente, no de un perfil oficial Logout OP.
Los avisos estáticos pendientes no se presentan como corregidos por superar el gate.

Las regresiones nuevas cubren rollback, bloqueos, firma/claims, aislamiento por cliente,
scopes de revocación, registro, reintentos, duplicados, leases, worker averiado, TLS real,
redirecciones, cuerpos sin fin y cabeceras lentas. Los tests del RP rechazan además firmas,
issuer, audiencia, tiempos, nonce, evento, sujetos, algoritmos y tipos JWT incorrectos.

## Trazabilidad

La primera ejecución coordinada detectó una diferencia entre el mapeo JPA del payload y
`longtext` del esquema MariaDB, además de un almacén TLS del laboratorio sin entrada de
certificado de confianza. Se corrigieron el mapeo y el fixture. El primer retest de MariaDB
localizó una mezcla de zona local JDBC y UTC de Hibernate al forzar fechas vencidas en tests;
el fixture usa ahora una fecha pasada inequívoca. La prueba de logout sin redirect envía el
formulario CSRF real y comprueba 204, evitando esperar una navegación que ese estado no crea.

Una segunda pasada completa localizó un fixture H2 que despachaba inmediatamente un evento
sintético sin forzar su vencimiento; la precisión de la fecha podía dejarlo aún pendiente.
Se hizo explícita su disponibilidad y se repitió el runner completo desde `clean`.

El intento inicial queda en `.tmp/ses05-verified.log` y `.tmp/ses05-first-checks.json`.
Los retests conservan sus propios logs. No se sustituyen controles fallidos por resultados
manuales ni se usan coberturas acumuladas como aceptación final.

La ejecución definitiva está en `.tmp/ses05-verified-final.log`; los 28 estados proceden de
`target/security/checks.json`. El archivo privado `.tmp/ses05-delivery-2026-10-16/` conserva
log, checks e informes. El inventario final contiene **441 entradas**, todas cotejadas con
sus hashes actuales: **15 nuevas y 28 modificadas** respecto a OID-03, ninguna eliminada.
La biblioteca no cambia; el portal modifica sus dos fuentes de registro de clientes.

## Límites

La entrega es al menos una vez; el RP debe tolerar que una sesión ya cerrada reciba otro
cierre. Una caída del RP no deshace la revocación local, pero impide confirmar el cierre remoto
hasta la entrega. Los JWT validados solo localmente mantienen su ventana de validez anterior.

El portal administra los campos; su receptor de logout requiere el futuro BFF-04. La caducidad
silenciosa de una HttpSession exige los plazos propios del RP. Retención de outbox, métricas y
alertado del despliegue siguen en OPS-01/OPS-04. No se añade cifrado de Logout Tokens,
Front-Channel Logout, Session Management iframe, registro dinámico ni negociación por cliente.

Las pruebas usan bases, certificados y destinos efímeros locales. No se ha solicitado certificación
ni desplegado staging. Tampoco se ha cambiado la confianza del equipo ni enviado correo real.
BAS-03 conserva pendiente la ejecución de CI en la forja real y G1 continúa abierta.

El [backlog](../plan/identity-action-backlog-2026-10-15.json) queda con **12 tareas completadas,
1 en curso y 36 pendientes**. El siguiente incremento de implementación es **REC-01**,
notificaciones seguras de identidad sobre esta outbox, con expiración e idempotencia y pruebas
de correo simulado. La entrega SMTP real conserva su aceptación posterior con buzón autorizado.
