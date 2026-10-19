# Primer avance del plan de identidad

Fecha: 15 de octubre de 2026. Alcance: base verificable y corrección del listado y revocación de accesos autorizados. **G1 sigue abierta**: este incremento no implementa aún los agregados persistidos de sesión OP y concesión.

## Cambios entregados

- Un acceso renovable permanece visible aunque caduque su access token. La expiración efectiva contempla las credenciales todavía utilizables.
- El listado devuelve una fila por familia con ID y fecha original estables tras la rotación. El portal distingue el vencimiento del acceso actual y la posibilidad de renovación.
- Revocar desde la API y el portal invalida toda la familia, incluidos los descendientes emitidos. La operación comparte el bloqueo de raíz con refresh y conserva el aislamiento entre clientes, aplicaciones y otras concesiones del mismo cliente.
- La auditoría guarda el código real de aplicación en `app_code`; antes escribía el client ID, que además podía superar la longitud del campo.
- El simulador del portal distingue el contrato de roles de usuario y las definiciones de roles de aplicación. Una respuesta incorrecta del simulador impedía renderizar por completo el perfil en la prueba nueva.
- El runner coordinado incorpora `-Browser` para Chromium del servidor y del portal real. El recolector exige los informes de navegador solicitados y permite seleccionar un fichero de controles por etapas sin sobrescribir un intento fallido.

El [ADR 0001](../adr/0001-sesiones-concesiones-y-revocacion.md) documenta sesión OP, transacción, concesión, familia, credenciales y sesión del portal, junto con los límites de autorización. Se conserva el motor OIDC y la resolución de formato cliente → aplicación → global.

## Contrato del incremento

`GET /admin/user/{userId}/sessions` sigue siendo una API propia de administración. `id` identifica la familia, no la credencial renovada. `createdAt` conserva la creación original. `expiresAt` representa el fin de la vida útil restante; `accessExpiresAt`, `refreshExpiresAt` y `renewable` distinguen sus componentes.

`POST /admin/user/{userId}/sessions/{sessionId}/revoke` usa el ID estable del listado. Un ID de descendiente no se interpreta como otra sesión. El propietario o superadmin conserva sus permisos; el rol de administrador de una aplicación no autoriza accesos ajenos. Una revocación repetida es idempotente en sus efectos.

El portal presenta **Accesos autorizados** y explica que la revocación alcanza sus renovaciones. Esta operación no cierra la sesión SSO ni elimina el consentimiento recordado. El usuario puede autorizar otra concesión posteriormente.

## Verificación ejecutada

La base previa quedó copiada en `.tmp/action-plan-baseline-2026-10-15/`: 355 ficheros de auth-server, 16 de auth-rs-lib y 107 del portal, con hashes y estado Git. Se preservaron los cambios locales existentes. Los 21 controles iniciales pasaron: 243 tests del servidor, 95 MariaDB, 16 de biblioteca, 37 del portal y 30 E2E del simulador (3 omitidos).

Antes de corregir producción se añadieron seis regresiones: todas fallaron por los tres problemas reproducidos, tanto con OPAQUE como con JWT. Después se amplió la matriz a 16 casos. Los resultados actuales y su procedencia están en [la evidencia estructurada](../audit/identity-action-results-2026-10-15.json).

| Verificación actual | Resultado |
| --- | --- |
| Java, `clean verify` | 260 tests, sin fallos ni omisiones |
| MariaDB aislada, esquema canónico y `ddl=validate` | 111 tests, sin fallos ni omisiones |
| auth-rs-lib | 16 tests, sin fallos ni omisiones |
| Portal unitario | 37 tests |
| Recolector de evidencias | 5 tests |
| Cobertura Java | 94,628 % líneas; 90,295 % ramas; gates 90/90 conservados |
| Chromium del servidor | 8 aprobados |
| Portal con simulador | 31 aprobados; 4 omitidos por ser exclusivos del servidor real |
| Portal con auth-server real/H2 efímera | 12 aprobados; 23 omitidos por ser exclusivos del simulador |
| Contrato frontend/backend | 65 endpoints coincidentes |
| OSV | 130 coordenadas públicas del servidor y 34 de biblioteca; sin coincidencias en la consulta |
| npm audit | Sin vulnerabilidades notificadas, inventarios completo y de runtime |
| SpotBugs/FindSecBugs | Gate aprobado; avisos completos por prioridad en la evidencia |
| Secretos | Escaneo de directorios de los tres proyectos, con configuración acotada y resultados en la evidencia |

Las carreras prueban ambos órdenes: una rotación que ya tiene el bloqueo no deja descendientes válidos después de revocar, y una revocación que tiene el bloqueo impide la renovación posterior. También se comprueban grants sin refresh, refresh caducado con access vigente, familia desaparecida del listado tras revocar, IDs de descendientes rechazados, propietario ajeno y supervivencia de otra concesión del mismo cliente o de otra aplicación.

El navegador real verifica rotación con ID estable y revocación selectiva desde otro contexto autenticado: el refresh revocado responde `invalid_grant` y el otro acceso sigue funcionando. La prueba controlada verifica cómo se muestra un access caducado con refresh válido.

La primera ejecución completa detectó dos fallos en la preparación de las pruebas nuevas del portal. Se conservó su fichero original de controles; se corrigió el simulador y se utilizó un contexto independiente para la segunda autenticación. Se repitieron formato, tipos, lint, contrato, unitarios, build y ambas suites E2E del portal. El resultado vigente combina etapas identificadas; no se presenta el intento inicial como aprobado. Los informes históricos de auth-server del 8 de octubre permanecen intactos. Los JSON generados del portal se actualizan, con sus versiones anteriores preservadas en el snapshot.

## Estado y siguiente incremento

| Tarea | Estado tras este avance | Alcance pendiente |
| --- | --- | --- |
| BAS-01 | Completada | Nueva base y resultados identificados |
| BAS-02 | Completada | El ADR fija contratos; implementarlos corresponde a sus tareas posteriores |
| BAS-03 | Parcial | Runner local y evidencias coordinados; falta ejecución en la forja real |
| BAS-04 | Parcial | Invariantes preservados y límites documentados; falta cerrar perfil objetivo y políticas de latencia |
| SES-01 | Completada | Reproducción antes/después y matriz de permisos/ámbitos documentada |
| SES-02 | Pendiente; siguiente incremento | Sesión OP, binding, concesión y familia persistidas, FKs/índices y fixtures |
| SES-03 | Parcial | Falta servicio único y barreras de emisión/revocación para consentimiento, recuperación, logout y cierre global/SSO |
| SES-04 | Parcial | Falta paginación, actividad, dispositivos y cierre de todas las sesiones |
| SES-06 | Parcial | Falta revocar frente a continuar autorización y validación de ventanas de caché/JWT en consumidores |

El siguiente trabajo es **SES-02**. La raíz sigue siendo el primer registro Token: no debe eliminarse mientras una familia viva dependa de su bloqueo. El listado aún lee el historial del usuario. Separar la persistencia permitirá retención y paginación adecuadas, además de unificar los ámbitos de revocación sin confundir concesión y sesión SSO.

La revocación de concesiones existentes no demuestra todavía una barrera global frente a creación concurrente de nuevas concesiones. Las operaciones de consentimiento y revocación global requieren la unificación prevista en SES-03. No se da por corregida esa matriz por pasar las pruebas de revocación individual.

## Límites de la evidencia

Se ejecutó en Windows con JDK 21.0.2, Node 24.21.0, npm 11.19.0, MariaDB en contenedor efímero y Chromium. No se modificaron bases reales, no hubo despliegue ni publicación, y los adaptadores de correo de las suites están sustituidos.

La introspección observa la revocación después del commit. Un consumidor que valide un JWT únicamente por firma y expiración puede aceptarlo hasta `exp`; su ventana de caché/consulta debe concretarse y probarse en el siguiente trabajo de integración. Es la distinción recogida por [RFC 7009, sección 3](https://www.rfc-editor.org/rfc/rfc7009.html#section-3).

No se acredita certificación oficial OIDC, staging HTTPS, coordinación entre varios nodos ni ejecución de CI remota. El análisis estático conserva avisos que deben clasificarse; cero coincidencias en OSV/npm/directorios de secretos describe esas consultas, no una garantía general de ausencia de fallos.
