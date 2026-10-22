# ADR 0019: estado compartido para sesiones y límites

Fecha: 2026-10-22. Estado: aceptado; implementación CLU-01 lista para integración tras checks requeridos.

## Contexto

El BFF y el OP conservaban sesiones en memoria por proceso y el limitador solo coordinaba dentro de
una instancia. Con más de un nodo, una cookie podía llegar a un proceso que no conocía su sesión y
los límites de autenticación podían repartirse entre nodos. La caída de un almacén compartido no
debe habilitar un almacén local que cambie el resultado de autorización o debilite los límites.

## Decisiones

- PostgreSQL es el almacén común: ya forma parte del estado necesario para autenticar y su conexión
  de staging ya usa TLS con verificación de nombre. No se introduce un servicio Redis adicional.
- Spring Session JDBC comparte las sesiones HTTP del OP. La auto-inicialización del esquema se
  desactiva; `db/schema.sql` es la definición canónica.
- Cada atributo de sesión OP se serializa con límites y filtro de clases, se cifra con AES-GCM y
  lleva el marcador `auth-session-attribute:v1`. El índice de principal no se guarda para evitar
  nombres de usuario en claro. No se promete compatibilidad de sesión entre versiones de aplicación
  incompatibles; una sesión que no se pueda leer falla cerrada.
- Las sesiones BFF y las transacciones OAuth pendientes se guardan en tablas separadas. Una tabla
  `auth_bff_capacity_guard` con filas independientes para sesiones y transacciones serializa las
  altas antes de contar filas, para que altas concurrentes no superen el máximo. Sus
  payloads se cifran con AES-GCM, llevan versión y usan el hash de su identificador como contexto
  autenticado. El índice de cierre por `sid` y `sub` usa HMAC con separación de dominio; los valores
  originales no se escriben en esos índices.
- Los límites por IP, cuenta, cliente y origen permitido usan buckets PostgreSQL atómicos con
  pseudónimos HMAC. Las ventanas caducan en base al reloj de la base. La tabla tiene límite
  configurable (`AUTH_SHARED_STATE_RATE_LIMIT_MAX_KEYS`, 100.000 por defecto); una fila guard
  serializa únicamente la creación de claves nuevas. Una tabla llena rechaza buckets nuevos con
  429, sin expulsar presupuestos activos ni hacer crecer el almacén sin límite.
- El perfil por defecto carga Spring Session JDBC desde el starter. El perfil local excluye esa
  auto-configuración y usa `AUTH_SHARED_STATE_MODE=memory`; las pruebas de flujos existentes
  mantienen sesiones servlet de una sola instancia. Boot 4 no ofrece `spring.session.store-type`.
- La indisponibilidad JDBC produce `503`, `Retry-After: 1` y `Cache-Control: no-store`; no hay
  fallback local. Las tablas nuevas se vacían en el guard de restauración para no revivir sesiones,
  transacciones de login ni ventanas de limitación capturadas en una copia antigua.

## Consecuencias y límites

La afinidad de sesión deja de ser necesaria para estos almacenes y dos repositorios contra la misma
base pueden leer la misma sesión. El despliegue de varias instancias sigue bloqueado hasta CLU-02 y
CLU-03, que coordinan el resto de pasos sensibles y comprueban la pérdida de un nodo. La aplicación
debe compartir claves compatibles entre nodos y mantener TLS `verify-full`; cambiar la clave de
cifrado requiere conservar la clave anterior durante la lectura de datos aún sellados.

La prueba local usa H2 para el serializador, las operaciones BFF y el fallo cerrado. La atomicidad
de `ON CONFLICT`, la capacidad compartida y el aislamiento entre dos conexiones se validan con el
check PostgreSQL de CI; Docker no estaba disponible en el host local al preparar este avance.
