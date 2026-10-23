# Revisión de cambios del 21 de octubre de 2026

La arquitectura ha avanzado de forma sustancial desde MFA-02. La implementación tiene buenas
defensas y pruebas, pero hay incidencias de integración y defectos concretos que impiden considerar
cerrada la validación del conjunto. Esta revisión no modifica código de producción ni declara
certificación OIDC, aceptación de dispositivos físicos o preparación para producción.

## Revisiones examinadas

- auth-server: `74b3089477a771e9f6304437f4aadf6bb79b196a`, main actualizado mediante fast-forward
  desde `a502e67` (59 commits). También se consultó la historia desde `00b51d2`, referencia anterior.
- portal-admin: `origin/main` en `31dbe3901da55be79a1e5d37f29d482a2f5bc3a3`.
- auth-rs-lib: `origin/main` en `6b89904b05451c6c163ad3397dc4b2c414a6a366`.
- Los dos repositorios hermanos mantienen cambios locales antiguos: se revisaron sus fuentes remotas
  con `git show`, sin reset, stash, checkout ni mezcla de esos cambios.

La revisión abarca principalmente BFF, step-up administrativo, SDK bearer, rotación de claves,
retención, auditoría, configuración de staging y la evidencia de CI. No es una auditoría exhaustiva
línea por línea de todo el producto.

## Hallazgos priorizados

### R1 · P1 · La imagen actual falla en la integración coordinada

El [run auth-e2e 39405069619](https://github.com/construk/auth-e2e/actions/runs/39405069619)
prueba `sha-74b3089477a771e9f6304437f4aadf6bb79b196a`: **7 escenarios pasan y 3 fallan**,
incluidos los reintentos. Fallan logout, acceso del superadministrador y acceso del administrador
de aplicación. La captura de logout muestra el mensaje de salida incompleta; las otras capturas
muestran `502 Bad Gateway`. El gateway registra cierre prematuro del upstream de auth-server a las
10:04:35 y posteriormente upstream inaccesible. No basta atribuirlo a selectores desactualizados.

La causa raíz de la indisponibilidad no queda determinada en esta revisión: debe contrastarse el
estado y exit code del contenedor, OOM, recursos del runner, red y posibles interferencias de otros
stacks. No se ha demostrado que sea un defecto del código de logout. El job que propone la actualización
también falla al consultar `projectCards` mediante GitHub CLI. Hay además ejecuciones `action_required`.

**Aceptación:** reproducir el conjunto con versiones fijadas, conservar estado de contenedores ante
fallo, resolver la causa y obtener todos los escenarios en verde antes de promover la combinación.
El job `Image / e2e` del push a main está omitido por diseño; el verde de Image no acredita este resultado.

### R2 · P1 · Una reducción de TTL permite retirar una clave demasiado pronto

`AdminKeyService.retirableAt`, líneas 163–168, suma a `deactivated_at` el máximo TTL de los
**clientes actuales**, calculado por `ClientRepository.maxSignedTokenLifetimeSeconds`.
`AdminAppService` permite modificar esos TTL. No se conserva el máximo vencimiento de los tokens
emitidos con la clave, ni una ventana histórica que no pueda disminuir.

Ejemplo de lectura del código: se emite un ID token de 3600 segundos; se reduce el TTL a 60 segundos
y se sustituye la clave. La retirada queda permitida a los 120 segundos, aunque el ID token original
pueda seguir vigente casi una hora. También puede acortarse la ventana después de la desactivación.
El test actual mantiene constante el máximo TTL y no reproduce esta secuencia.

**Corrección:** persistir una fecha mínima de publicación basada en los vencimientos efectivamente
emitidos o en un límite histórico conservador que nunca disminuya. Contemplar ID/access/logout
tokens y concurrencia entre emisión y rotación. Añadir el caso de reducción de TTL a las pruebas.

### R3 · P2 · El BFF no acepta todos los algoritmos que el servidor permite activar

`AdminKeyService.create`, línea 44, admite RS256/384/512 y ES256/384/512. Sin embargo,
`BffOidcClient.ALGORITHMS`, líneas 31–32, solo acepta RS256, ES256 y PS256. Al activar RS384,
RS512, ES384 o ES512, el BFF rechaza los ID tokens y los logout tokens emitidos por su propio OP.

**Corrección:** definir una política explícita de algoritmos por RP/cliente, validar su compatibilidad
con la clave que se activa y cubrir login y back-channel logout con cada algoritmo permitido.
No ampliar indiscriminadamente la lista a algoritmos simétricos o `none`.

### R4 · P2 · El límite de respuesta HTTP del BFF no limita la memoria consumida

`BffHttp.send`, líneas 57–61, usa `BodyHandlers.ofByteArray()` y comprueba el tamaño después.
Por tanto recibe y almacena el cuerpo completo antes de rechazarlo. Afecta discovery, JWKS,
token endpoint, UserInfo y respuestas de la API administrativa. No es un SSRF demostrado: los
destinos están restringidos; el defecto es la ausencia de un límite efectivo durante la lectura.

**Reproducción local:** se compiló el fichero BffHttp original con Java 21 y su anotación Spring;
un HttpServer local envió 1 MiB. El transporte recibió el cuerpo antes de lanzar
`OP response too large`, aunque el límite declarado es 64 KiB. Harness conservado en
`.tmp/review-2026-10-21/ReviewBffHttp.java` (ignorado por Git).

**Corrección:** usar un subscriber que cancele al superar el límite o una lectura acotada que cierre
el stream; probar Content-Length y transferencia fragmentada. Separar los límites de respuestas
OIDC y exportaciones administrativas si estas requieren tamaños distintos.

### R5 · P2 · La protección de auditoría no separa los permisos de aplicación y purga

`db/schema.sql`, líneas 34–45, permite DELETE si `auth.audit_purge` vale `on`.
`RetentionService.auditLog`, línea 202, activa esa variable usando la misma cuenta JDBC que el resto
del servidor. La comprobación evita borrados accidentales ordinarios, pero cualquier SQL ejecutado
con esa cuenta puede activar la excepción y eliminar filas, incluso recientes: el trigger no verifica
la antigüedad. La cuenta propietaria del esquema también puede alterar el trigger.

No se ha demostrado una inyección SQL. El problema es que esta barrera no protege frente a una
cuenta de aplicación comprometida y no justifica la afirmación de que esta cuenta nunca puede borrar.

**Corrección:** separar propietario, runtime y proceso de mantenimiento, revocar DELETE/UPDATE al
runtime y ofrecer una purga restringida por antigüedad y permisos. Mantener la exportación/anclaje
externo como requisito separado para mayor resistencia a manipulaciones.

### R6 · P2 · Retención y auditoría nuevas no se ejecutan en la suite PostgreSQL

`scripts/verify_postgresql.sh`, línea 38, y su equivalente PowerShell usan una lista explícita
de clases que omite `RetentionServiceTest` y `OperationsEndpointsTest`. Los tests de retención sí
pasan en H2 en el job verify; eso no comprueba la rama PostgreSQL con `SET LOCAL`, el trigger
de auditoría ni los bloqueos reales de la nueva limpieza.

**Corrección:** incluir pruebas PostgreSQL para purga autorizada/no autorizada, retención de filas
recientes, FK, idempotencia y concurrencia con refresh/revocación. No basta con añadir unit tests
que solo verifiquen el texto de la sentencia.

### R7 · P2 · El resumen máquina del plan está desactualizado

Las tareas del JSON y `PLAN_ACCION_ESTADO.md` coinciden en **38 completadas, 3 en curso y
14 pendientes**. Sin embargo, `execution.summary` del mismo JSON sigue en **23/3/29** y señala
`BAS-06` como siguiente implementación, aunque ya está completada. Los gates conservan una
evaluación del 15 de octubre. Esto puede hacer que una continuación automatizada elija mal el trabajo.

**Corrección:** generar/resolver el resumen desde las tareas y validar en CI recuentos, siguiente
tarea, dependencias y coherencia de los gates. No cerrar gates solo porque sus tareas figuren completadas.

## Otras mejoras detectadas

- `BffLoginTransactions.start` responde a capacidad agotada con IllegalStateException y el endpoint
  público `/bff/portal-admin/login` no está en AuthenticationRateLimitFilter. El límite acota memoria,
  pero llenar transacciones puede impedir nuevos inicios durante su vigencia y producir 500.
  Añadir control de admisión y respuesta 429/503, incluyendo sesiones llenas en callback.
- `BffOidcClient.endpoint` usa URI.create sin convertir IllegalArgumentException a OidcException;
  `tokenRequest` acepta expires_in sin rango positivo ni protección ante overflow al sumar al reloj.
  Son rutas de error ante respuestas inesperadas del OP; deben fallar de forma controlada.
- La suite Conformance filtra PR por harness/workflows y no por fuentes Java del protocolo.
  El último verde consultado es `b960110`, anterior a OPS-01..04. Incluir cambios de seguridad,
  endpoints, criptografía, persistencia y configuración en sus disparadores, o una política de
  ejecución obligatoria antes de aceptar una combinación.
- Las 3 pruebas nuevas de scripts de release lanzan .sh directamente. En Windows nativo fallan
  con WinError 193; el resto de pruebas Python pasa. Definir soporte Linux explícito o adaptar la
  invocación mediante bash con pruebas correspondientes.
- El store BFF es local a la instancia, igual que transacciones pendientes y replay cache.
  Está documentado y es aceptable para una instancia, pero no acredita HA ni logout en varios nodos.
- La exportación de auditoría devuelve como máximo 1000 filas, sin cursor. Ventanas densas necesitan
  paginación estable por fecha e id para exportar todo sin omisiones.

## Aspectos bien integrados

- El BFF elimina tokens del navegador y mantiene Code + PKCE S256, state, nonce, comprobación
  de firma/issuer/audience/azp/tiempos/sub y asociación con la transacción de login.
- Cookies __Host-, Secure, HttpOnly, SameSite y CSRF ligado a la sesión y origen en escrituras.
- Proxy con destino fijo, validación de rutas, cabeceras limitadas y sin seguimiento de redirects.
- Refresh concurrente serializado; el refresh que llega después del logout no reconstruye la sesión
  y revoca la credencial rotada. Las escrituras no se reintentan automáticamente.
- Step-up basado en la concesión persistida y autenticación humana reciente; el iat de un refresh
  no eleva la garantía. WebAuthn exige evidencia reciente con UV para esas operaciones.
- SDK con modos JWT/introspección explícitos, validación de issuer y audience, separación de tipos,
  roles acotados y cachés con política de caducidad/revocación documentada.
- PostgreSQL canónico y ddl-auto=validate; métricas de cardinalidad acotada y puerto de gestión
  separado; cifrado AES-GCM contextual con claves versionadas; CI y dependencias fijadas.
- Separación más clara entre documentación vigente e informes históricos.

Estas ampliaciones no contradicen OIDC por existir fuera de su protocolo. BFF, roles, step-up,
retención, auditoría y operación son capas adicionales. La compatibilidad depende de preservar los
contratos y las comprobaciones, no de que OIDC obligue a implementar cada función.
Referencias: [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html) y
[Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html).

## Verificación y límites

- [Verify del SHA actual](https://github.com/construk/auth-server/actions/runs/39404862475):
  771 tests Java, 0 fallos, 0 errores y 1 omitido; 36 tests de scripts pasan en Linux.
  Artefactos descargados y XML examinados: cobertura **96,496 % líneas / 90,058 % ramas**.
  Umbrales 90/90 conservados. SpotBugs: 344 hallazgos y 0 de prioridad 1 según el checker existente;
  esto no significa ausencia de defectos o de avisos de otras prioridades.
- PostgreSQL, seguridad y navegador del mismo run constan en verde; no se han presentado como
  ejecuciones locales de esta sesión.
- [Conformance](https://github.com/construk/auth-server/actions/runs/39342513533): official e interop
  en verde sobre `b960110`, con la limitación de revisión indicada arriba.
- Portal y biblioteca tienen CI propio en verde sobre sus respectivos main consultados.
- Reejecución Python local: 36 tests, 33 pasan y 3 errores por la invocación Linux en Windows.
- No se repitió el build completo de Java 25 ni PostgreSQL/navegador local: aquí Java activo es 21,
  Maven global es 3.8.6 y el daemon Docker está parado. Se contrastaron los artefactos y runs del
  commit exacto en lugar de reutilizar cifras históricas como si fueran actuales.
- No se modificaron los ajustes de GitHub. La protección de rama consultada no devuelve checks
  obligatorios ni reviews requeridas; activar protección no prueba por sí solo que se exijan gates.
- OPS-05, restauración, carga, dispositivos físicos y CLU permanecen pendientes. No se ha desplegado.

Prioridad propuesta: resolver R1, corregir R2/R3, endurecer R4/R5 con R6 y hacer coherente R7;
después continuar con aceptación de staging, carga y restauración antes de ampliar capacidades.
