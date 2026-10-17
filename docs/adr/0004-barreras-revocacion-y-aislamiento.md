# ADR 0004: barreras de revocación y aislamiento transaccional

Fecha: 2026-10-15. Estado: aceptado e implementado en SES-03. Continúa los [agregados de SES-02](0002-persistencia-sesiones-concesiones.md) y las [políticas de BAS-04](0003-perfil-oidc-politicas-y-limites.md).

## Barrera por sujeto

Toda creación de códigos/concesiones, rotación, retirada de consentimiento, cierre OP explícito y cambio de credenciales comparte el bloqueo persistido del usuario. La sesión HTTP y sus `synchronized` siguen siendo coordinación local, no el mecanismo que decide si una autorización continúa vigente.

`UserSecurityLock`, implementado como fragmento de `UserRepository`, conserva `findByUserIdForUpdate` como entrada única. Requiere una transacción existente. En la primera adquisición recarga la entidad bajo `PESSIMISTIC_WRITE`: una consulta previa del mismo contexto de persistencia puede haber quedado obsoleta mientras esperaba. Una adquisición repetida de ese bloqueo conserva los cambios propios aún no confirmados; no debe recargar y perder un cambio de contraseña, bloqueo o incremento de época que la misma transacción acaba de realizar.

La primera adquisición hace flush como una consulta de bloqueo de JPA, para incluir también usuarios recién insertados por la misma transacción. Los usuarios ya existentes se bloquean antes de modificarlos; los servicios de administración y provisión respetan ese orden.

Se incorpora `security_epoch` a usuario, sesión OP, código y concesión. No es un claim público. La evidencia de login captura la época del `SecurityUser` que verificó las credenciales; un segundo factor la conserva. El cierre global o cambio de credenciales incrementa la época bajo bloqueo, cierra OP/bindings, revoca concesiones y marca códigos como usados dentro de la misma transacción. Así se rechaza incluso una autenticación antigua que todavía no había creado una OP, o cuyo resultado de contraseña se entrega después de la revocación. Una autenticación nueva con credenciales vigentes obtiene la época actual y puede crear otra OP.

El estado efectivo de una concesión exige además que su época coincida con la del usuario. El refresh no actualiza la época ni convierte una concesión anterior en una nueva autorización. Se conservan la razón y fecha del primer cierre de cada agregado; repetir una operación no reactiva nada. Los intentos pueden generar nuevos eventos de auditoría sin repetir efectos sobre las credenciales.

## Consentimiento con recibo persistido

El booleano de una continuación no acredita que el consentimiento siga vigente. La aceptación conserva en `PreAuthContext` el ID del consentimiento guardado; el código HTTP copia ese recibo a `consent_id`. No hay FK desde ese campo, porque retirar el consentimiento elimina su fila y debe dejar inservible la referencia anterior.

La aceptación, retirada y emisión final se serializan por usuario. Antes de emitir un código se vuelve a comprobar el consentimiento vigente, los scopes, el recibo cuando existe y la decisión explícita de `prompt=consent`. Al canjearlo se comprueban de nuevo época y recibo, además de PKCE, propietario, redirect, uso único y estado OP. La retirada elimina el consentimiento mediante un DELETE SQL acotado y cierra familias/códigos del cliente bajo el mismo bloqueo. Una decisión anterior no puede restaurarlo al reanudar una URL guardada. El usuario puede otorgar un consentimiento nuevo y recibir un recibo diferente.

Las sobrecargas internas sin binding OP siguen siendo entradas de confianza del servidor, sin ruta HTTP alternativa. Quien emite un código por ellas es responsable de haber satisfecho los gates interactivos; el canje conserva las comprobaciones de época, cuenta, cliente y credencial. El flujo HTTP usa la variante con evidencia, OP y recibo.

## Aislamiento admitido

Las operaciones de seguridad requieren **READ_COMMITTED**. Se configura explícitamente en Hikari mediante `spring.datasource.hikari.transaction-isolation=TRANSACTION_READ_COMMITTED`. No se cambia la configuración global de MariaDB ni se desactiva su protección de snapshots.

La comprobación del bloqueo consulta también el aislamiento real de la conexión. Una llamada dentro de una transacción externa REPEATABLE_READ, SERIALIZABLE o READ_UNCOMMITTED se rechaza **antes de leer o modificar el usuario**, con `temporarily_unavailable`. Fuera de `/authorize` se devuelve HTTP 503 y `Retry-After: 1`; en autorización solo se usa el callback tras validar cliente/redirect. El llamador debe finalizar su transacción y volver a ejecutar la operación completa con el aislamiento admitido. No se confirma una revocación parcial, se cambia de aislamiento a mitad de transacción ni se reintenta una escritura dentro de un contexto ya fallido.

Esta decisión procede de una regresión reproducida: con un snapshot previo se podían omitir filas nuevas en H2, y la MariaDB 11.8 fijada por la suite devolvía error 1020 al intentar bloquear o modificar datos posteriores a ese snapshot. El bloqueo por usuario y READ_COMMITTED proporcionan lecturas actuales después de esperar; la recarga explícita descarta también la caché de primer nivel de JPA. Se eliminó el intento intermedio de resolverlo únicamente bloqueando una consulta de IDs.

Los endpoints MVC responden a fallos transitorios de acceso a datos y de disponibilidad con un error OAuth controlado, sin detalles SQL o de conexión. Esto no promete que cualquier operación sea reintentable de forma parcial: la revocación se repite como operación completa y la emisión conserva sus reglas de uso único. Una interrupción de red después de emitir tokens mantiene los límites ya definidos para códigos y reutilización de refresh.

## Ámbitos de cierre

`AuthorizationRevocationService` coordina consentimiento, cambios de credenciales, cierre explícito de OP, cierre global y logout normal. Sustituye al antiguo servicio de revocación de credenciales. `GrantLifecycleService.revokeLocked` continúa siendo el punto compartido que escribe el estado terminal de concesión/familia para protocolo, administración, reutilización de refresh y operaciones por ámbito.

| Operación | Efecto implementado | Lo que puede continuar |
| --- | --- | --- |
| Concesión individual | Cierre de su familia y credenciales; mismo bloqueo que refresh | Otras concesiones y OP; una autorización nueva válida |
| Retirar consentimiento | Cierre de concesiones/códigos de ese cliente para el usuario y eliminación del consentimiento | Otras aplicaciones, OP y un consentimiento nuevo explícito |
| Logout normal | Cierra la OP de ese navegador y después invalida HttpSession con CSRF | Concesiones offline ya establecidas |
| Cerrar una OP explícitamente | Cierra la OP propia elegida, todos sus bindings, códigos y concesiones asociadas, también offline o sin refresh | Otras OP y concesiones no vinculadas a esa OP |
| Cierre global | Incrementa época, cierra todas las OP/bindings y concesiones, invalida códigos de ese usuario | Otras identidades; login nuevo con credenciales actuales |
| Cambio/bloqueo de credenciales | Misma barrera global; los servicios existentes la aplican a contraseña, temporal, bloqueo y rotación de tarjeta cuando se solicita revocación | Las reglas de desbloqueo no restauran la evidencia anterior |

El cierre OP explícito comprueba la propiedad en el servidor y responde igual ante un ID inexistente o de otro usuario. No modifica identidades, roles o consentimientos de otras aplicaciones. Los servicios por dispositivo/global quedan preparados para SES-04; **este incremento no añade sus endpoints ni controles del portal**.

Los flujos pendientes no se borran remotamente de la memoria de otro navegador: quedan inutilizables por el estado persistido y requieren evidencia/decisión nueva. La comprobación final no confía en un gate anterior. Un request que esperaba cuando logout invalidó su HttpSession recibe una salida controlada en vez de reutilizarla o propagar `IllegalStateException`.

## Orden de exclusión y límites

La adquisición inicial es siempre el usuario. Bajo ese bloqueo se visitan OP/bindings o familias/concesiones y, después, sus credenciales. Los recorridos de lotes tienen orden estable de IDs. Al conservar el bloqueo del usuario, otra emisión o revocación de ese sujeto no puede intercalar una nueva familia entre enumerar y cerrar. No se envía correo ni se llama a un RP desde esos bloqueos.

La introspección del OP observa el cierre tras commit en una petición posterior. Un JWT validado solo por firma conserva la ventana `exp` más tolerancia documentada en BAS-04; el cierre de una fila no modifica su firma. No se cancelan efectos ya autorizados ni se garantiza invalidación push de una API externa.

Siguen pendientes SES-04 (API, paginación y portal), el resto de SES-06 (matriz de navegador de esas acciones y ventanas de consumidores), SES-05 (notificaciones RP/outbox), MFA-03 (step-up por acción), SDK y CLU-02 (continuaciones compartidas/CAS entre nodos). Los cambios SQL son para instalación nueva del esquema canónico, sin migraciones de datos de producción.

## Verificación y fuentes

`RevocationBarrierTest` cubre OPAQUE/JWT, recibos retirados, OP múltiples, acceso offline y sin refresh, cierre global, epoch capturada antes del cierre, credenciales, contexto JPA obsoleto, emisión y canje en ambos órdenes frente a revocación, y rechazo/rollback/reintento fuera de una transacción incompatible. `UserSecurityLockTest` prueba recarga y reentrada; las pruebas de continuaciones cubren logout concurrente y respuestas controladas. Se comparten los helpers HTTP en `BrowserSessionTestSupport`.

- [MariaDB: aislamiento y snapshots](https://mariadb.com/resources/blog/isolation-level-violation-testing-and-debugging-in-mariadb/).
- [MariaDB: bloqueo FOR UPDATE dentro de transacciones](https://mariadb.com/docs/server/reference/sql-statements/data-manipulation/selecting-data/for-update).
- [RFC 7009: alcance de revocación](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.1).
- [OIDC Core: offline access](https://openid.net/specs/openid-connect-core-1_0.html#OfflineAccess).
