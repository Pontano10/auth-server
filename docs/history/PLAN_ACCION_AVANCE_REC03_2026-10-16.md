# Avance REC-03: recuperación segura de contraseña

Fecha: **16 de octubre de 2026**. Estado: **REC-03 completada; 28 controles finales aprobados**.

El [ADR 0013](../adr/0013-recuperacion-segura-de-contrasena.md) fija el contrato y la
[guía de recuperación](../PASSWORD_RECOVERY.md) detalla uso, API, límites y operación.

## Cambios

- Solicitud anónima con respuesta genérica y resolución asíncrona por intención cifrada; solo
  usuarios habilitados con correo vigente verificado pueden recibir el secreto de 256 bits.
- Propósito propio, HMAC, versión, epoch, destinatario, expiración absoluta, consumo atómico,
  cinco intentos, cuotas por cuenta y origen, reenvío y desactivación configurables con límites.
- La intención fija su caducidad al solicitarla y deduplica la emisión tras caídas del worker.
  Cambiar TTL no la renueva. Cambios de correo, prueba o credenciales suprimen las intenciones
  anteriores, incluidos resets temporales mediante la fecha independiente de la época.
- Confirmación con política global, historial y dos copias de contraseña. Se rechaza la actual
  aunque falte historial; se completa el historial inicial, se estabilizan empates y se corrige
  la excepción de consulta con tamaño cero. El cambio autenticado comparte ese registro.
- Revocación común de todas las sesiones, códigos y credenciales, incluso offline, con motivo
  PASSWORD_RECOVERY. Se identifican los accesos previos como potencialmente comprometidos,
  se cancelan retos y se limpian solo bloqueos de contraseña. No se retiran factores MFA.
- Aviso transaccional sin contraseña y auditoría por identificador. El navegador no recibe una
  sesión nueva ni revoca identidades ajenas; conserva solo una transacción válida de retorno.
- Página con CSRF, marca, contexto, política y mensajes; secretos solo en el cuerpo del POST,
  sin enlaces derivados de Host, destinos arbitrarios ni persistencia JavaScript.
- Corrección del lector compartido de credenciales: refresca bajo bloqueo los registros leídos
  antes de esperar al usuario, evitando perder intentos o aceptar un secreto ya cancelado.

## Validación

Las [evidencias coordinadas](../audit/identity-action-rec03-results-2026-10-16.json), los
[resultados oficiales locales](../audit/identity-action-rec03-official-2026-10-16.json) y el
[contraste de fuentes](../audit/identity-action-rec03-changes-2026-10-16.json) identifican la pasada.

| Control | Resultado |
| --- | --- |
| Runner completo | **28 controles aprobados**, `verification_passed=true`, informes completos |
| Java `clean verify` | **494 pruebas**, sin fallos, errores u omisiones |
| MariaDB, esquema canónico con `validate` | **271 pruebas**, sin fallos, errores u omisiones |
| Nuevas regresiones Java | **34**: 23 de recuperación/persistencia y 11 de configuración, historial y origen; las 23 primeras se repiten en MariaDB |
| Scripts / biblioteca / portal unitario / RP Python | **24 / 16 / 49 / 14 aprobadas** |
| Interoperabilidad independiente | **70 escenarios**, 35 + 35 OPAQUE/JWT |
| Chromium | **85 aprobadas**: 21 backend/consumidor, 34 portal simulado y 15 + 15 portal real; exclusiones por modo conservadas |
| Suite oficial local Basic/Config | **72 módulos**: 48 `PASSED`, 8 `WARNING`, 8 `REVIEW`, 8 `SKIPPED`; 0 fallos |
| JaCoCo | **96,358% líneas / 90,592% ramas**, gates 90/90 sin nuevas exclusiones |
| SpotBugs/FindSecBugs | Completo, **273 avisos: 0 P1, 88 P2 y 185 P3**, sin nuevas exclusiones |
| Dependencias y secretos | OSV Maven/PyPI, npm completo y runtime, Gitleaks en los tres repositorios aprobados |

Los cinco avisos adicionales frente a REC-02 son dos detecciones de endpoints, dos lecturas de
query que se usan para rechazar ese transporte y una referencia a configuración Spring mutable
compartida por inyección. Esa referencia se mantiene como dependencia Spring y no se expone por HTTP;
no se clonan servicios/configuración ni se añade una exclusión para ocultar el aviso. Los avisos
existentes mantienen su revisión; superar el gate no implica haberlos corregido todos.

Las dos pruebas nuevas de Chromium consumen correo simulado desde un fichero privado del fixture,
fuera del directorio HTTP. Comprueban revocación de acceso/refresh, rechazo de contraseña anterior,
retorno a la transacción con consentimiento conservado y obligación de completar la tarjeta MFA.
No acreditan entrega a un buzón real.

Las pruebas cubren respuestas genéricas, cifrado, idempotencia, origen/CSRF, propósito,
expiración, cuotas, bloqueo/deshabilitación, cambio de prueba/dirección/época/contraseña,
reintentos SMTP, política e historial, recuperación concurrente y reentrada sin omitir MFA.
Los casos de contadores y cancelación obsoletos usan barreras y transacciones independientes.

## Trazabilidad

La primera regresión pública reproduce la ausencia del endpoint. Las iteraciones intermedias
permanecen en `.tmp/rec03-*.log`, sin convertirlas en aceptación. Un caso de navegador esperaba
un consentimiento nuevo aunque ya estaba aprobado: se ajusta a la reentrada OIDC normal,
conservando el consentimiento. El fixture fuerza la elegibilidad temporal de sus eventos como
las pruebas de outbox existentes; no altera los plazos de las credenciales.

La revisión reprodujo dos fallos reales del nuevo lector JPA antes de corregirlo:
`.tmp/rec03-concurrency-red.log` pierde un intento (2 esperados, 1 guardado) y permite usar un
secreto cancelado durante un reenvío. La corrección refresca la entidad bajo el bloqueo, sin
cambiar su orden usuario → reto. La comprobación focalizada posterior aprueba esas dos carreras
junto con MFA y verificación de correo. La pasada definitiva parte de clean y conserva sus
propios informes y hashes; no acumula cobertura de intentos anteriores.

## Límites y siguiente incremento

SMTP real, infraestructura multinodo, alertado/retención, BFF, SDK y staging mantienen su propia
aceptación. El control por origen es local. Un JWT validado solo localmente y las cachés conservan
sus ventanas. No se modifica silenciosamente MFA ni se presenta esta recuperación de contraseña
como recuperación de factores o de una identidad civil comprometida.

REC-04 continúa con recuperación de factores y códigos de respaldo; REC-05 cerrará la UX ampliada.
BAS-03 y G1 mantienen pendiente la ejecución en la forja real. Los avisos, revisiones y omisiones
locales de Basic/Config no se convierten en certificación OpenID.

La pasada aceptada es `.tmp/rec03-verified-complete.log`, desde clean; los intentos anteriores
conservan sus estados. El archivo privado `.tmp/rec03-delivery-2026-10-16/` conserva log e informes.
Se cotejan **465 fuentes**: **9 nuevas, 22 modificadas y ninguna eliminada** frente
a REC-02. Biblioteca y portal permanecen sin cambios de fuente. No se modificó código después
de la pasada; las ediciones finales corresponden a documentación y evidencias.

El plan queda en **15 completadas, 1 en curso y 33 pendientes**. El siguiente incremento de
implementación es REC-04; BAS-03 y G1 conservan sus condiciones externas pendientes.
