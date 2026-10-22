# ADR 0020: coordinación atómica de autorización entre nodos

Fecha: 2026-10-22. Estado: aceptado para CLU-02; condicionado a los checks obligatorios del PR.

## Contexto

CLU-01 comparte la sesión HTTP del OP, pero dos peticiones concurrentes con la misma cookie
todavía podían cargar la misma versión de `auth.transactions` antes de que cualquiera guardara su
cambio. Los bloques `synchronized` de `PreAuthContext`, MFA y controladores solo coordinan hilos de
una JVM. Además, un trabajador de outbox calculaba vencimientos con el reloj del nodo que lo
ejecutaba, lo que podía hacer que otro nodo adelantado reclamara una entrega antes de tiempo.

## Decisiones

- En el modo compartido JDBC, un filtro Servlet adquiere un advisory lock de sesión de PostgreSQL
  antes de `SessionRepositoryFilter` y lo conserva hasta que Spring Session termina de guardar la
  sesión. El identificador de cookie se convierte en una clave HMAC con dominio propio; el valor de
  la cookie no se usa como clave visible de PostgreSQL. Todos los nodos deben compartir la misma
  clave `app.pepper` y la misma base.
- Se serializan las rutas OP que leen o modifican el estado interactivo: authorize, login, logout,
  consentimiento, MFA, passkeys, password y recuperación. Las peticiones sin cookie no tienen una
  sesión existente que bloquear. Una cookie duplicada, vacía o excesiva se rechaza; una espera
  agotada o un fallo de PostgreSQL devuelve 503 con `Retry-After` y sin fallback local.
- La espera usa tiempo monotónico del proceso (5 s por defecto, máximo configurable de 30 s). El
  lock se libera en `finally` mediante el cierre del lease y la devolución de su conexión. El perfil
  local en memoria sigue siendo de una instancia y no ofrece exclusión distribuida.
- `synchronized` se conserva como protección intra-JVM y para mutaciones de los agregados, pero la
  garantía entre instancias en modo JDBC es el advisory lock. Los códigos OAuth continúan
  consumiéndose con bloqueo de fila y estado persistido; consentimiento y cambios de factores
  bloquean al usuario antes de las filas dependientes. La evidencia de step-up y la operación
  administrativa ahora comparten la transacción y el bloqueo del usuario, y su auditoría solo se
  confirma junto a una operación correcta.
- El outbox conserva claves de evento únicas, incremento y reclamación condicional atómicos, un
  lease token distinto por intento y finalización cercada por ese token. Vencimientos, selección de
  eventos y backoff usan la hora de PostgreSQL compartida, no el reloj de cada worker. La entrega
  externa sigue siendo al menos una vez: los tokens de back-channel reutilizan un `jti` estable por
  evento para permitir deduplicación en el RP; una respuesta SMTP perdida puede causar un correo
  duplicado.
- Las operaciones de red del consumidor outbox permanecen fuera de la transacción de base de
  datos. Para las rutas interactivas, el orden externo es advisory lock de sesión → lectura/guardado
  de Spring Session. En las transacciones de identidad se mantiene usuario → sesión OP o familia
  de tokens → filas dependientes (binding, grant, código, consentimiento o credencial), según el
  flujo; no se adquieren locks de familia o sesión antes del lock del usuario.

## Consecuencias y límites

Las continuaciones y retos que viven en la sesión dejan de depender de la afinidad al alternar nodos
cuando el modo JDBC está activo. Los estados consumibles que viven en tablas siguen protegidos por
sus compare-and-set o bloqueos de fila. La espera por sesión puede reducir el paralelismo de flujos
que comparten cookie, lo cual es deliberado para evitar sobrescrituras.

Cada petición OP con sesión mantiene una conexión JDBC adicional durante el ciclo Servlet completo,
además de las conexiones que puedan necesitar sus transacciones. Debe dimensionarse y vigilarse el
pool frente a la concurrencia real; CLU-03 debe medir saturación y timeout al alternar dos nodos.
El despliegue continúa limitado a una instancia hasta completar esas pruebas de dos nodos, pérdida
de proceso y recuperación. El reloj de PostgreSQL coordina leases; validaciones criptográficas y
expiraciones de tokens siguen requiriendo sincronización de reloj de los nodos.

No hay cambio de esquema. La prueba PostgreSQL real de dos conexiones queda en el check obligatorio
de CI; la ejecución local con H2 no demuestra la semántica de `pg_try_advisory_lock`.
