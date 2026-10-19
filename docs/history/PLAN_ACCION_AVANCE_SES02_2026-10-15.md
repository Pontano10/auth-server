# Segundo avance: SES-02

Fecha: 15 de octubre de 2026. **SES-02 completada y verificada. G1 sigue abierta.**

La sesión OP, el binding por cliente, la concesión y la familia tienen persistencia independiente. Una rotación ya no usa como bloqueo la primera fila Token. El [ADR 0002](../adr/0002-persistencia-sesiones-concesiones.md) fija el modelo y sus límites; los resultados completos están en [la evidencia estructurada](../audit/identity-action-ses02-results-2026-10-15.json).

## Cambios entregados

- Cuatro tablas nuevas con FKs, índices, unicidad, creación, versión, expiración y revocación con razón. `db/schema.sql` es el esquema canónico para una base vacía; no se añadió migración legacy ni se modificó una base real.
- La evidencia de autenticación y los scopes originales pertenecen a la concesión. Se eliminan sus columnas duplicadas de Token. El refresh conserva esa evidencia, su recurso y el vencimiento absoluto original.
- La sesión OP se vincula a HttpSession mediante una referencia del servidor. Los headers de dispositivo no autorizan ni seleccionan sesiones. La etiqueta es informativa.
- La vida absoluta del OP se configura con `OIDC_OP_SESSION_MAX_LIFETIME_SECONDS`: 43.200 segundos por defecto, rango 60–2.592.000. La inactividad también respeta `server.servlet.session.timeout`.
- El OP caducado o revocado exige autenticación nueva. Un código pendiente ligado a un OP cerrado falla con `invalid_grant`; una pérdida de autenticación durante `/authorize` produce el error OIDC mediante el redirect validado.
- La concesión y sus credenciales conservan vida propia. Cerrar el OP no revoca automáticamente sus concesiones, especialmente el acceso offline ya concedido. La revocación explícita de una concesión sí invalida su familia.
- Se centraliza el estado de concesión/familia usado por protocolo, administración, consentimiento y cambios de credenciales. La introspección comprueba ese estado, además de la credencial. El listado consulta credenciales utilizables y no depende del historial completo ni de una fila Token raíz.
- El borrado de cliente elimina sus credenciales, códigos, familias, concesiones y bindings en orden de FK, y conserva la sesión OP y los accesos independientes.

## Pruebas y correcciones

Las pruebas detectaron un conflicto de versión cuando una revocación esperaba a una renovación concurrente. Se corrige recargando la entidad con bloqueo, antes de usar su versión. Las operaciones toman primero el bloqueo del usuario y después los agregados/credenciales de su recorrido; las familias de un lote se procesan en orden estable.

La matriz añade identidad independiente de familia, permisos originales frente a reducción de scope, vencimiento de refresh no extensible, unicidad concurrente de binding, caducidad OP frente a acceso offline, cierre OP frente a códigos pendientes, sujeto bloqueado, revalidación al emitir código, FKs/duplicados y borrado de cliente. Los recorridos OPAQUE/JWT y las dos carreras de renovación/revocación siguen incluidos.

El fixture de caducidad se corrigió para usar el mapeo `Instant` de producción, evitando diferencias de zona horaria entre JDBC Timestamp/H2 y MariaDB DATETIME. Los intentos intermedios fallidos se conservan en sus logs y no se usan como aceptación; la siguiente tabla corresponde a la ejecución completa final.

| Verificación | Resultado |
| --- | --- |
| Runner coordinado | 23 controles aprobados |
| Java, `clean verify` | 282 tests, 0 fallos/errores/omisiones |
| MariaDB aislada, esquema canónico, `ddl=validate` | 122 tests, 0 fallos/errores/omisiones |
| auth-rs-lib | 16 tests aprobados |
| Portal unitario | 37 tests aprobados |
| Recolector de evidencias | 5 tests aprobados |
| Cobertura Java | 94.792% líneas; 90.385% ramas; mínimos 90/90 conservados |
| Chromium del servidor | 8 aprobados |
| Portal con simulador | 31 aprobados, 4 omitidos por corresponder al servidor real |
| Portal con auth-server real y H2 efímera | 12 aprobados, 23 omitidos por corresponder al simulador |
| Contrato portal/backend | 65 endpoints coincidentes |
| SpotBugs/FindSecBugs | Completo; 271 avisos, 0 de prioridad 1; gate aprobado |
| OSV y npm audit | Sin coincidencias/vulnerabilidades notificadas en los inventarios consultados |
| Secretos | Directorios de los tres proyectos, sin hallazgos con la configuración declarada |

La verificación se reproduce con `scripts/verify_security.ps1 -MariaDb -Secrets -Frontend -Browser -NodeDirectory <runtime>` y el recolector de evidencias. Los hashes de fuentes identifican el código revisado. Se conservó el trabajo local anterior en `.tmp/ses02-before-2026-10-15/`. La biblioteca y el portal se han validado contra el backend nuevo sin cambiar sus fuentes en este incremento.

## Estado del plan y siguiente paso

El [backlog](../plan/identity-action-backlog-2026-10-15.json) queda con **4 tareas completadas, 5 en curso y 40 pendientes**. Se conservan las evidencias del [primer incremento](PLAN_ACCION_AVANCE_2026-10-15.md).

El siguiente paso es cerrar **BAS-04**, que fija el perfil y las políticas de aceptación pendientes, y terminar **SES-03** sobre esta persistencia: ámbitos de revocación, flujos interactivos y matriz de emisión frente a revocación. Dispositivos, cierre de todas las sesiones, paginación, outbox/Back-Channel Logout, BFF, perfil de consumidores y varias instancias siguen en sus tareas. La persistencia nueva no acredita por sí sola esos efectos.

Una prueba destructiva elimina la credencial inicial para demostrar la independencia del bloqueo. No se ha añadido una purga: los digests de refresh rotados deben conservarse para detectar reutilización hasta su vencimiento. El uso de JWT local continúa sujeto a `exp` o consulta de estado; no hay garantía de revocación remota instantánea.

No se ejecutó certificación oficial OIDC, CI remota, staging HTTPS ni prueba de varias instancias. No hubo despliegue, publicación, envío real de correo ni cambio de bases ajenas a las suites.
