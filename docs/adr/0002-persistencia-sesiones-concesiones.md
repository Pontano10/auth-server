# ADR 0002: persistencia de sesiones OP, concesiones y familias

Fecha: 2026-10-15. Estado: implementado en SES-02; verificación y límites en el [segundo avance](../history/PLAN_ACCION_AVANCE_SES02_2026-10-15.md).

Se concreta la dirección del [ADR 0001](0001-sesiones-concesiones-y-revocacion.md). El motor OAuth/OIDC y el contrato del portal se conservan; cambia el almacenamiento canónico para una instalación nueva.

## Agregados y responsabilidades

| Tabla | Responsabilidad |
| --- | --- |
| `oidc_op_session` | Usuario autenticado en el OP, evidencia actual, creación, actividad, caducidad por inactividad/absoluta, etiqueta informativa y estado |
| `oidc_op_client_binding` | Vínculo único de sesión OP y cliente registrado; creación, actividad y estado |
| `oidc_authorization_grant` | Permisos y recurso originales, usuario, cliente, binding opcional, evidencia de autenticación original y vida efectiva |
| `oidc_token_family` | Identidad y bloqueo independientes de Token, concesión, actividad, vencimiento absoluto del refresh, vida efectiva, reutilización y revocación |
| `oidc_token` | Credencial emitida y su estado: digests, scopes efectivos, formato, vencimientos y enlaces de rotación |

Los cuatro agregados tienen ID generado por el servidor, versión optimista, creación, revocación y razón de revocación. La implementación actual emite una familia por concesión; una restricción única asegura esa relación. Dos autorizaciones producen concesiones distintas, aunque compartan usuario, cliente y binding.

`AuthCode.binding` enlaza el recorrido del navegador. El canje HTTP conserva ese vínculo. Las autorizaciones internas sin sesión de navegador pueden crear una concesión sin binding; no existe un parámetro público que permita al cliente seleccionar u omitir la sesión OP. El ID de HttpSession y los headers de dispositivo no son identificadores de estos agregados.

Se eliminan `grant_scopes`, `authenticated_at` y `authentication_methods` de Token: pertenecen a la concesión original. Una reducción de scope en refresh cambia el token nuevo, no la autorización original ni su evidencia. La evidencia actual de la sesión OP puede cambiar por una nueva autenticación o MFA, sin reescribir concesiones anteriores.

## Vida de la sesión OP

La referencia OP se guarda únicamente en HttpSession, junto con el sujeto y la fecha de autenticación que la originó. La evidencia de contraseña/MFA establecida por el servidor permite crear la primera sesión OP. Una referencia revocada, caducada o cuyo registro desapareció requiere contraseña nueva; no se sustituye silenciosamente por una sesión válida.

En la decisión inicial, `oidc.op-session-max-lifetime-seconds` limitaba la vida absoluta desde la autenticación a un máximo predeterminado de 43.200 segundos. La configuración vigente usa 2.592.000 segundos (30 días) como techo del servidor; el ajuste global inicial de 12 horas de `SessionSecurityService` es una política independiente. Acepta de 60 a 2.592.000 segundos. La expiración efectiva también respeta `HttpSession.maxInactiveInterval`, configurado mediante `server.servlet.session.timeout`. La actividad no prolonga el límite absoluto. Reautenticarse puede renovar el límite; cambiar de cuenta no reasigna el sujeto de la sesión anterior. Ver [seguridad de sesión](../SESSION_SECURITY.md) y [configuración OIDC](../OIDC_CONFIGURATION.md).

Cerrar la sesión OP conserva su referencia hasta invalidar HttpSession: eliminarla antes permitiría que una petición concurrente, todavía autenticada, crease otra sesión OP sin contraseña. Los códigos pendientes asociados a una sesión OP cerrada fallan con `invalid_grant` al canjearse.

El logout existente cierra la sesión del OP. Las concesiones offline ya emitidas conservan su propia vida y pueden renovarse: la ausencia de una sesión del navegador no revoca por sí sola ese acceso. Es la separación prevista por [OIDC Core, sección 11](https://openid.net/specs/openid-connect-core-1_0.html#OfflineAccess). El futuro cierre explícito de dispositivo/todas las sesiones tendrá que aplicar también el ámbito de concesiones declarado por su contrato.

## Bloqueos y estado efectivo

La emisión, la rotación y las revocaciones de concesiones existentes toman primero el bloqueo del usuario. La familia tiene después su propio bloqueo, seguido del estado de concesión y de las credenciales. La emisión de código y el binding toman el bloqueo del usuario antes de comprobar la sesión OP. Las revocaciones por lotes recorren familias en orden estable. El bloqueo del usuario serializa operaciones sobre su identidad; no serializa a todos los usuarios de un cliente.

Una lectura preliminar puede quedar obsoleta mientras espera ese bloqueo. Para una familia versionada se recarga con `EntityManager.refresh(..., PESSIMISTIC_WRITE)` antes de usar su estado. Consultar la entidad versionada con bloqueo y refrescarla después puede fallar antes de alcanzar ese refresco. Las pruebas verifican ambos órdenes de revocación y renovación.

El estado efectivo requiere una credencial utilizable, familia y concesión vigentes y propietarios coincidentes. La introspección no acepta una credencial solo por conservar `revoked=false`. El listado consulta credenciales utilizables con sus agregados; ya no necesita cargar todo el historial ni encontrar la credencial inicial.

La revocación de refresh, la revocación administrativa de concesión, el consentimiento y los cambios de credenciales comparten la actualización de los agregados y de las credenciales afectadas. Revocar únicamente un access token mediante `/revoke` conserva su política previa sobre esa credencial. El alcance de revocación de credenciales relacionadas sigue siendo una política compatible con [RFC 7009, sección 2.1](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.1).

## Persistencia, retención y límites

- `db/schema.sql` contiene FKs e índices para instalación vacía. No se aplicó a una base real ni se implementó migración legacy.
- La raíz de la familia no es una fila Token. Eliminar una credencial inicial en una prueba destructiva no elimina el bloqueo de su familia. Esto no autoriza a purgar digests de refresh rotados: son necesarios para detectar su reutilización hasta su vencimiento. Esta ADR se redactó antes del proceso de retención actual; `RetentionService` los purga tras la expiración más la gracia configurada, siete días por defecto. Ver [retención y limpieza](../OPERATIONS.md#retención-y-limpieza-ops-04).
- Borrar un cliente elimina primero credenciales y códigos; después familias, concesiones y bindings. Conserva la sesión OP independiente y los accesos de otros clientes.
- SES-03 sigue pendiente de cierre: deben completarse razones/ámbitos globales, revalidación de flujos interactivos concurrentes, cierre de dispositivos/todas las sesiones y la matriz de emisión frente a revocación. Tener un bloqueo de usuario no acredita toda esa semántica.
- El listado sigue sin paginación ni API de dispositivos. Back-Channel Logout, BFF y coordinación de transacciones de HttpSession entre nodos pertenecen a tareas posteriores.
- Un JWT validado únicamente por firma y expiración conserva su ventana hasta `exp` o consulta de estado. No se anuncia revocación remota instantánea ni nuevas capacidades en Discovery.
