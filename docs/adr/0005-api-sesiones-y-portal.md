# ADR 0005: API de sesiones y controles compartidos del portal

Fecha: 2026-10-15. Estado: implementado en SES-04. Continúa las [barreras de revocación](0004-barreras-revocacion-y-aislamiento.md).

## Contrato administrativo

Estas rutas propias amplían la administración del producto. No anuncian capacidades OIDC nuevas ni alteran el contrato de `/authorize`, `/token`, introspección o revocación OAuth. Todos los recorridos reutilizan los servicios y bloqueos de SES-03.

| Método y ruta bajo `/admin/user/{userId}` | Resultado |
| --- | --- |
| GET `/sessions?page=0&size=20` | Página de familias con acceso o renovación utilizables |
| GET `/op-sessions?page=0&size=20` | Página de sesiones OP, incluidas caducadas y cerradas |
| POST `/sessions/{sessionId}/revoke` | Revoca la familia elegida y sus credenciales |
| POST `/op-sessions/{sessionId}/revoke` | Cierra la OP elegida y revoca bindings, códigos y concesiones asociadas |
| POST `/sessions/revoke-all` | Incrementa época y cierra OP, códigos y concesiones del usuario, también las no vinculadas a una OP |

Los dos GET devuelven `{items,total,page,size}`; la página empieza en cero. Se admiten `page` entre 0 y 1.000.000 y `size` entre 1 y 100. Fuera de rango o formato se responde 400. El orden es creación descendente e ID ascendente como desempate. El contrato anterior de array en `/sessions` se sustituye directamente: el proyecto está en preproducción y el portal se actualiza conjuntamente.

La base pagina familias con `exists` sobre credenciales utilizables, por lo que la rotación no multiplica filas. Después se leen únicamente las credenciales utilizables de esas familias. No se carga todo el historial para paginar en Java. La consulta OP pagina entidades sin fetch de colecciones y dispone de índice `(user_id,created_at,id)`, que sustituye al índice simple cubierto por su prefijo. El predicado de credenciales es compartido entre selección de familias y lectura acotada; comprueba época, cuenta habilitada, propietario/cliente y estado/vida de familia, concesión y credencial.

Las páginas son lecturas de estado actual en READ_COMMITTED: el total y los elementos pueden cambiar durante una renovación o cierre concurrentes y entre páginas. No constituyen un snapshot histórico. El servidor no mantiene locks de escritura durante la navegación; el portal permite recargar y vuelve a una página existente si la última queda vacía.

## Identificadores y fechas

`SessionResponse.id` sigue siendo el ID estable de familia, no un token. `createdAt` es la creación de la concesión, `lastUsedAt` la última emisión o renovación de esa familia, `accessExpiresAt` y `refreshExpiresAt` las fechas de la credencial representada. `expiresAt` es el final efectivo restante, acotado por familia y concesión. `renewable` exige refresh actual, sin sustitución y vigente. `state` distingue `ACCESS_AND_REFRESH`, `REFRESH_ONLY` y `ACCESS_ONLY`; las familias inutilizables se excluyen. `accessTokenFormat` distingue OPAQUE/JWT; `opSessionId` es nullable para concesiones internas sin binding.

La OP expone autenticación, `lastSeenAt` de uso SSO, caducidad efectiva mínima entre idle/absoluta, límite absoluto, razón/fecha de cierre y estado `ACTIVE`, `EXPIRED`, `REVOKED` o `INVALIDATED`. Cerrar sesión normalmente no elimina el acceso offline: esa OP cerrada sigue visible y permite revocar explícitamente sus accesos asociados. Repetir el cierre no restaura ni modifica el primer estado terminal, aunque registra el nuevo intento en auditoría.

La etiqueta «Navegador» representa una sesión OP. No identifica hardware verificado ni autentica una huella del dispositivo. No se incorporan geolocalización, IP o user-agent a este contrato. La actividad SSO y la emisión/renovación no se presentan como medición de uso de APIs.

## Permisos, auditoría y cierre local

Cada ruta exige propietario de `sub` o `ROLE_GLOBAL_superadmin`. Un administrador de aplicación puede gestionar sus propias sesiones como propietario; su rol no autoriza gestionar las sesiones de otra identidad. El cierre OP verifica además pertenencia; un ID ajeno e inexistente responden 404. El cierre de familia conserva la comprobación de propiedad. El cierre global y por OP utiliza la auditoría transaccional ya existente, con el actor autenticado y el ámbito correspondiente; no se duplica al añadir el controlador.

`current` se deriva en el servidor del bearer autenticado, resolviendo su familia/binding. No procede de parámetros del portal ni de un nuevo claim `sid`. Las escrituras responden `{currentSessionRevoked:boolean}`. Si alcanzaron el acceso actual, el portal limpia tokens y transacciones locales, vuelve al login y comunica el cierre a las pestañas del mismo cliente, sin pedir otro refresh ni volver a revocar. El epoch local existente impide restaurar un refresh tardío. En los demás casos actualiza ambos listados.

El componente `UserSessionsComponent` se comparte entre Mi perfil y la ficha global del usuario. Ofrece páginas independientes, estados y confirmación para los tres ámbitos; cancelar no emite el POST. Al cambiar de identidad o destruir la vista se cancelan suscripciones para no restaurar datos anteriores. La ficha global sigue protegida por los permisos y rutas existentes.

## Límites y continuación

El cierre no cancela una petición ya autorizada. Los consumidores que solo validan JWT por firma conservan su ventana `exp` y tolerancia; no se añade invalidación push. Back-Channel Logout y entrega mediante outbox continúan en SES-05. La aceptación de consumidor independiente y sus ventanas de caché permanece en SES-06/SDK; esta interfaz no sustituye esas pruebas ni certifica OIDC.

No se añaden migraciones ni se modifica una base desplegada. El esquema canónico es para instalación nueva. La retención/purga del historial de OP y credenciales sigue en su tarea operativa: no se borran digests de refresh necesarios para detectar reutilización.
