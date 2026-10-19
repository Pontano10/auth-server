# Avance SES-04: sesiones y dispositivos en API y portal

Fecha: **15 de octubre de 2026**. Estado: **SES-04 completada; G1 abierta**.

Se entrega el [contrato de administración de sesiones](../adr/0005-api-sesiones-y-portal.md) sobre las barreras de SES-03. Las [evidencias](../audit/identity-action-ses04-results-2026-10-15.json) corresponden al runner completo final `.tmp/ses04-verified.log`.

## Cambios entregados

- API de accesos autorizados y navegadores OP con paginación real en SQL, límites de entrada y orden estable. La rotación conserva una fila por familia; un acceso caducado sigue visible si su renovación continúa vigente.
- Fechas de autenticación, última actividad SSO, última emisión/renovación, caducidad efectiva y estados explícitos. Las OP cerradas/caducadas siguen accesibles para revocar sus concesiones offline. La etiqueta de navegador no acredita un dispositivo físico.
- Cierre de familia, de un navegador con sus accesos asociados y de todas las sesiones del usuario. Se reutilizan exclusión por sujeto, época y auditoría transaccional; no se duplican los escritores de revocación.
- Propietario y superadministrador tienen autorización explícita en cada ruta. El administrador de aplicación no puede gestionar sesiones de otras identidades por tener ese rol.
- Componente compartido `UserSessionsComponent` para Mi perfil y ficha global, con confirmación, cancelación sin escrituras, errores y navegación por páginas. Se elimina la lógica duplicada de presentación, carga y revocación.
- El servidor identifica el acceso actual desde el bearer autenticado y devuelve si la acción lo ha revocado. El portal limpia inmediatamente la sesión local y avisa a sus otras pestañas. Las lecturas se cancelan al cambiar de identidad; la ficha anterior se oculta al iniciar otra selección.
- Un predicado compartido selecciona credenciales utilizables. Las consultas no materializan todo el historial para paginar en Java; el índice OP compuesto sustituye al simple redundante. Los nombres/campos de cuatro respuestas se contrastan entre servidor y TypeScript junto con las rutas.

El GET `/admin/user/{userId}/sessions` pasa de array a `{items,total,page,size}`; el portal se actualiza conjuntamente. Las nuevas rutas OP y cierre global, y los detalles de los campos, se documentan en el ADR. Se mantiene el esquema canónico de instalación nueva, sin migración de datos productivos.

## Verificación final

| Control | Resultado |
| --- | --- |
| Runner coordinado | 23 controles aprobados |
| Java `clean verify` | 340 tests, sin fallos/errores/omisiones |
| MariaDB efímera, esquema canónico, Hibernate validate | 165 tests, sin fallos/errores/omisiones |
| auth-rs-lib | 16 tests aprobados |
| Portal unitario | 43 tests aprobados |
| Recolector de evidencia | 5 tests aprobados |
| JaCoCo | 95.157% líneas / 90.359% ramas; gates 90/90 sin nuevas exclusiones |
| Chromium backend | 8 aprobados |
| Portal con OP simulado | 32 aprobados; 6 omitidos que corresponden al modo real |
| Portal con auth-server/H2 efímera | 14 aprobados; 24 omitidos que corresponden al modo simulado |
| Contratos | 68 rutas y 4 respuestas coincidentes |
| SpotBugs/FindSecBugs | Completo, 278 avisos: 0 P1 / 85 P2 / 193 P3; gate aprobado |
| Dependencias | OSV servidor/biblioteca y npm completo/runtime sin avisos en los inventarios consultados |
| Secretos | Escaneos de directorio de los tres proyectos sin hallazgos |

Se añaden 10 casos de API/integración, ejecutados también en MariaDB, y 6 unitarios del portal. La matriz cubre OPAQUE/JWT, paginación, renovación, estados idle/absoluto/época, permisos, auditoría y cierre por ámbito. Chromium verifica cancelación, paginación, cierre de otro navegador, cierre global, limpieza del acceso actual y reautenticación con una cookie antigua. La captura `.tmp/portal-sessions.png` del portal corresponde a la vista real de sesiones.

Los tres P3 añadidos son entradas informativas `SPRING_ENDPOINT` de los nuevos métodos del controlador; sus permisos y negativas están cubiertos. No hay nuevos P1/P2. Los restantes avisos estáticos no desaparecen por aprobar el gate. Los intentos anteriores se conservan en `.tmp/ses04-*.log`, incluidos los imports de Pageable y la fixture de fecha JDBC corregida para usar JPA; no se usan como aceptación final.

## Reproducción y continuidad

```powershell
.\scripts\verify_security.ps1 -MariaDb -Secrets -Frontend -Browser `
  -NodeDirectory 'C:/Dev/Proyectos/Release/auth-server/.tmp/node-runtime/node-v24.21.0-win-x64' `
  -PortalDirectory 'C:/Dev/Proyectos/Release/portal-admin'
python -m unittest discover -s scripts/tests
python scripts/collect_security_evidence.py --portal-test-log .tmp/ses04-verified.log --output-directory .tmp/ses04-evidence
```

Runtime verificado: JDK 21.0.2, Node 24.21.0 y npm 11.19.0. Los 381 archivos inventariados tras SES-03 coincidían al empezar. El manifiesto actual contiene 442 entradas y amplía el inventario a scripts/E2E; no significa que se hayan creado esa cantidad de archivos. Fuentes, informes y hashes quedan trazados en `.tmp/ses04-delivery-2026-10-15/`. El trabajo local previo se conserva, sin commits ni despliegue.

El [backlog](../plan/identity-action-backlog-2026-10-15.json) queda con **7 tareas completadas, 2 en curso y 40 pendientes**. Sigue **SES-06**, para completar la aceptación de ventanas JWT/caché en un consumidor independiente y los casos restantes de la matriz. BAS-03 mantiene pendiente la ejecución en la forja real; **G1 continúa abierta**.

Estas APIs son una ampliación administrativa del producto. No añaden Back-Channel Logout ni invalidación push en consumidores que solo validan JWT por firma; mantienen su ventana `exp` y tolerancia. La actividad mostrada no mide uso de APIs. Las páginas reflejan estado actual, no un snapshot histórico estable durante cambios concurrentes. La retención de OP/credenciales y la detección de refresh reutilizado mantienen sus reglas existentes.

No se ejecutó certificación OIDC oficial, CI remota, staging público HTTPS, consumidor independiente ni varias instancias. No hubo publicación, correo real ni cambios de bases externas a las suites.
