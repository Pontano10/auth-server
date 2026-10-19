# Avance SES-03: revocación y barreras persistidas

Fecha: **15 de octubre de 2026**. Estado: **SES-03 completada; G1 abierta**.

Se completa el núcleo de revocación por ámbito del [ADR 0004](../adr/0004-barreras-revocacion-y-aislamiento.md). Las [evidencias actuales](../audit/identity-action-ses03-results-2026-10-15.json) corresponden a una ejecución completa final; las cifras e intentos anteriores se conservan como históricos.

## Cambios implementados

- Una época de seguridad persistida distingue la autenticación anterior al cierre global/cambio de credenciales de un login nuevo. Se captura del principal que verificó la contraseña y se conserva en MFA, OP, código y concesión. No se puede convertir evidencia antigua en una OP nueva por tener un timestamp de finalización posterior.
- El consentimiento aprobado guarda un recibo persistido. Antes de emitir y canjear un código se revalidan época, consentimiento/scopes y estado OP. Retirar consentimiento invalida el recibo; reanudar un flujo aprobado no lo restaura.
- `AuthorizationRevocationService` coordina consentimiento, cierre OP/global, credenciales y logout; sustituye al servicio anterior limitado a credenciales. El estado terminal de concesión/familia conserva su escritor común en `GrantLifecycleService` para protocolo, administración y reutilización de refresh.
- Cerrar una OP explícitamente alcanza bindings, códigos y concesiones asociadas, también offline o sin refresh. El cierre global alcanza todo el usuario; no afecta a otras identidades. Un logout normal conserva el acceso offline establecido.
- El bloqueo del usuario recarga estado JPA obsoleto y conserva modificaciones propias al volver a entrar. Admite usuarios insertados por la misma transacción. Los cambios de cuenta/provisión toman la barrera antes de modificar un usuario existente.
- READ_COMMITTED queda configurado explícitamente en Hikari. Se comprueba el aislamiento real y se rechazan transacciones incompatibles antes de modificar el sujeto. Los endpoints MVC responden a indisponibilidad/bloqueos transitorios con `temporarily_unavailable`, HTTP 503 y `Retry-After`, sin detalles internos.
- Una continuación que esperaba mientras logout invalidaba HttpSession termina de forma controlada. Los helpers HTTP compartidos se extraen a `BrowserSessionTestSupport`.

La API y la interfaz de cierre por OP/global, su paginación y confirmaciones siguen en **SES-04**. Este incremento hace utilizables las barreras en los recorridos existentes de contraseña, temporal, bloqueo, consentimiento y logout, y prepara los servicios para esas acciones nuevas.

## Regresiones y límites

La matriz añade **28 casos de integración**: OPAQUE/JWT, consentimiento retirado y nueva decisión, aislamiento entre dispositivos/aplicaciones, acceso sin refresh y offline, cierre global antes de crear una OP, contraseña, bloqueo/desbloqueo, contexto JPA obsoleto, emisión y canje frente a revocación en ambos órdenes, y rollback/reintento fuera de una transacción incompatible. Otras pruebas cubren el fragmento de bloqueo, claims de época, logout y errores MVC.

Se reprodujeron conflictos con snapshots en H2 y MariaDB; una consulta con lock no bastaba para hacer compatible un contexto anterior. Se eligió READ_COMMITTED como contrato de ejecución y se añadió rechazo explícito del aislamiento incompatible. No se desactivó la protección de snapshots del servidor SQL. La prueba de navegador detectó además la recarga de un usuario aún no insertado físicamente; se corrigió el flush de la primera adquisición y se añadió el caso de crear/bloquear en una única transacción.

Los intentos fallidos, incluido el primer runner completo con fallo de fixture, quedan en `.tmp/ses03-*.log`. La tabla siguiente usa exclusivamente `.tmp/ses03-verified.log`; no combina un resultado anterior para ocultar un control fallido.

| Verificación | Resultado final |
| --- | --- |
| Runner coordinado | 23 controles aprobados |
| Java `clean verify` | 330 tests, 0 fallos/errores/omisiones |
| MariaDB aislada, esquema canónico, `ddl=validate` | 155 tests, 0 fallos/errores/omisiones |
| auth-rs-lib | 16 tests aprobados |
| Portal unitario | 37 tests aprobados |
| Recolector | 5 tests aprobados |
| Cobertura Java | 95.074% líneas / 90.47% ramas; mínimos 90/90 sin exclusiones nuevas |
| Chromium servidor | 8 aprobados |
| Portal simulado | 31 aprobados; 4 omitidos del modo real |
| Portal con servidor real/H2 efímera | 12 aprobados; 23 omitidos del modo simulado |
| Contrato | 65 endpoints coincidentes |
| SpotBugs/FindSecBugs | Completo; 275 avisos, 0 de prioridad 1; gate aprobado |
| Dependencias | OSV y npm sin vulnerabilidades notificadas en los inventarios consultados |
| Secretos | Directorios de los tres proyectos sin hallazgos con la configuración declarada |

Se mantienen los avisos estáticos de otras prioridades. Los cuatro P3 añadidos corresponden a los dos sondeos de sesión invalidada y a las nuevas sobrecargas que propagan errores OAuth controlados; se revisaron junto con sus regresiones, sin nuevos P1/P2. El resultado no acredita ausencia de defectos desconocidos. El JWT validado solo por firma conserva la ventana de BAS-04; el consumidor independiente y sus cachés siguen en SDK/SES-06. El step-up por acción sigue en MFA-03; las continuaciones compartidas entre nodos, en CLU-02.

## Esquema, trazabilidad y siguiente entrega

El esquema canónico añade `security_epoch` a `oidc_user`, `oidc_op_session`, `oidc_auth_code` y `oidc_authorization_grant`, y `consent_id` a códigos. Son cambios de instalación nueva; no hay migración ni modificación de bases reales. Se compararon los 376 archivos inventariados tras BAS-04, sin diferencias al empezar; se guardó copia previa en `.tmp/ses03-before-2026-10-15/`. El manifiesto final contiene 381 archivos. No se modificaron fuentes de la biblioteca ni del portal.

Reproducción:

```powershell
.\scripts\verify_security.ps1 -MariaDb -Secrets -Frontend -Browser `
  -NodeDirectory 'C:/Dev/Proyectos/Release/auth-server/.tmp/node-runtime/node-v24.21.0-win-x64' `
  -PortalDirectory 'C:/Dev/Proyectos/Release/portal-admin'
python -m unittest discover -s scripts/tests
python scripts/collect_security_evidence.py --portal-test-log .tmp/ses03-verified.log --output-directory .tmp/ses03-evidence
```

Runtime: JDK 21.0.2, Node 24.21.0 y npm 11.19.0. Informes y hashes se conservan en `.tmp/ses03-delivery-2026-10-15/`.

El [backlog](../plan/identity-action-backlog-2026-10-15.json) queda con **6 tareas completadas, 3 en curso y 40 pendientes**. Siguiente: **SES-04**, sesiones/dispositivos en API y portal. BAS-03 y SES-06 conservan sus criterios restantes; G1 continúa abierta.

No se ejecutó certificación oficial, CI remota, staging HTTPS, consumidor independiente ni varias instancias. No hubo despliegue, publicación, correo real ni cambio de bases ajenas a las suites.
