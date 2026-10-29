# Plan de acción de identidad y autorización
Fecha del documento: **15 de octubre de 2026**, Europe/Madrid. Estado: **registro histórico de diseño y aceptación**. El estado actual, el trabajo pendiente y el backlog de propuestas están en la [hoja de ruta vigente](HOJA_DE_RUTA.md).

> **Nota vigente del 29-10-2026.** Este plan conserva el alcance inicial, el diseño y sus criterios de aceptación; los recuentos de tareas completadas pertenecen a cortes anteriores y no describen el estado actual. Las propuestas válidas del HTML que siguen sin implementar se consolidan en la [hoja de ruta vigente](HOJA_DE_RUTA.md), junto con las brechas de ecosistema y las condiciones para activarlas. Desde el 25-10 el proyecto es un monorepo: las menciones a `auth-e2e`, `portal-admin` y `auth-rs-lib` como repositorios, a GHCR, a MariaDB y a runners Windows describen el contexto de entonces.

El objetivo es completar auth-server como proveedor de identidad, portal administrativo y plataforma de integración de APIs. El plan cubre sesiones/revocación, conformidad independiente, recuperación, passkeys, BFF, biblioteca consumidora, operación, varias instancias y ampliaciones empresariales. Cada incremento debe producir un cambio utilizable y verificable.

El [backlog estructurado](plan/identity-action-backlog-2026-10-15.json) conserva las **56 tareas** con prioridad, dependencias, componentes, entregables y criterios de aceptación del plan inicial. Es material histórico, no una lista de trabajo vigente. Este documento conserva la secuencia y los contratos originales; el [registro de evidencia](PLAN_ACCION_ESTADO.md) conserva cierres y resultados fechados.

## 1. Alcance y punto de partida

| Proyecto | Responsabilidad en el plan |
| --- | --- |
| auth-server | Protocolo OAuth/OIDC, identidad, sesiones, factores, políticas, administración y operación |
| auth-rs-lib | Validación bearer, resolución de authorities y políticas de las APIs |
| portal-admin | Administración, autoservicio y sesión RP mediante BFF |
| auth-e2e | Suite e2e entre repositorios y matriz de compatibilidad `versions.yml` *(añadido 2026-10-18)* |

Repositorios: `auth-server`, `auth-rs-lib`, `portal-admin` y `auth-e2e` en github.com/construk, clonados como hermanos (los scripts buscan `../auth-rs-lib` y `../portal-admin`). El portal extraído sustituye a e3-front.

La referencia inicial fue el [informe del 8 de octubre](history/OIDC_HARDENING_2026-10-08.md) y sus [evidencias](audit/oidc-hardening-results.json). Durante la preparación se compararon sus 343 fuentes inventariadas y ninguna había cambiado. Sus resultados de 243 tests Java, 95 MariaDB, 16 de biblioteca y 37 del portal se conservaron como **históricos**, sin repetir tests para redactar el plan. La ejecución posterior de BAS-01 y del primer incremento renueva esa evidencia en el informe de avance, con resultados y fuentes propios.

La preparación inicial añadió documentos y backlog. El [primer avance de ejecución](history/PLAN_ACCION_AVANCE_2026-10-15.md) registra la nueva base, las regresiones reproducidas y la corrección del listado/revocación por concesión. El [ADR inicial](adr/0001-sesiones-concesiones-y-revocacion.md) concreta las fronteras y el contrato de ese incremento. En ese primer avance aún quedaban pendientes las sesiones OP persistidas, dispositivos y cierre global. Los nombres de entidades, endpoints y opciones futuros que siguen son propuestas, salvo los expresamente implementados y verificados en los avances.

El [segundo avance, SES-02](history/PLAN_ACCION_AVANCE_SES02_2026-10-15.md), completa después la persistencia de sesión OP, binding, concesión y familia definida por el [ADR 0002](adr/0002-persistencia-sesiones-concesiones.md). La familia ya no depende de la primera fila Token. Dispositivos, cierre global y los demás criterios pendientes mantienen abiertas sus tareas y G1; el backlog recoge el estado posterior a cada incremento.

El [avance BAS-04](history/PLAN_ACCION_AVANCE_BAS04_2026-10-15.md) fija el perfil, las políticas y los límites del [ADR 0003](adr/0003-perfil-oidc-politicas-y-limites.md), limita la vida del JWT de acceso y evita sobrescrituras entre extensiones. SES-03 continúa con las barreras de revocación; la suite oficial, step-up, consumidores y cierre global mantienen sus tareas propias.

El [avance SES-03](history/PLAN_ACCION_AVANCE_SES03_2026-10-15.md) implementa las barreras de época y consentimiento, el núcleo de cierre por OP/global y el aislamiento transaccional del [ADR 0004](adr/0004-barreras-revocacion-y-aislamiento.md). El [avance SES-04](history/PLAN_ACCION_AVANCE_SES04_2026-10-15.md) completa la API paginada y el portal compartido, con cierre individual, por navegador y global según el [ADR 0005](adr/0005-api-sesiones-y-portal.md). El [avance SES-06](history/PLAN_ACCION_AVANCE_SES06_2026-10-15.md) añade la aceptación del consumidor independiente y la matriz real del portal OPAQUE/JWT, según el [ADR 0006](adr/0006-aceptacion-consumidor-y-ventanas.md).

El [avance OID-01](history/PLAN_ACCION_AVANCE_OID01_2026-10-15.md) completa la preparación local de Basic OP y Config OP con suite fijada, catálogo y laboratorio HTTPS aislado, según el [ADR 0007](adr/0007-preparacion-conformidad-oidc.md). El [avance OID-02](history/PLAN_ACCION_AVANCE_OID02_2026-10-15.md) entrega el RP servidor y la API independientes, con 62 escenarios OPAQUE/JWT conforme al [ADR 0008](adr/0008-rp-y-api-independientes.md). El [avance OID-03](history/PLAN_ACCION_AVANCE_OID03_2026-10-16.md) corrige el reuso de códigos y el borrado concurrente, ejecuta los 72 módulos oficiales locales aplicables y completa 28 controles finales, según el [ADR 0009](adr/0009-reuso-codigo-y-suite-oficial-local.md).

El [avance SES-05](history/PLAN_ACCION_AVANCE_SES05_2026-10-16.md) añade la outbox transaccional y Back-Channel Logout, configura destinos desde el portal y verifica 70 escenarios independientes OPAQUE/JWT, conforme al [ADR 0010](adr/0010-outbox-y-backchannel-logout.md).

El [avance REC-01](history/PLAN_ACCION_AVANCE_REC01_2026-10-16.md) integra MFA por correo y avisos de bloqueo con contenido cifrado, expiración e interpretación explícita de fallos SMTP, conforme al [ADR 0011](adr/0011-notificaciones-seguras-de-identidad.md).

El [avance REC-02](history/PLAN_ACCION_AVANCE_REC02_2026-10-16.md) completa la verificación del correo vigente, con versión/fecha, retos de propósito propio, límites persistentes y autenticación reciente, conforme al [ADR 0012](adr/0012-verificacion-del-correo-actual.md).

El [avance REC-03](history/PLAN_ACCION_AVANCE_REC03_2026-10-16.md) completa recuperación segura de contraseña, con intención cifrada, consumo único, política/historial globales y revocación conservando MFA, según el [ADR 0013](adr/0013-recuperacion-segura-de-contrasena.md).

El [avance REC-04](history/PLAN_ACCION_AVANCE_REC04_2026-10-16.md) completa respaldos de un uso y reposición de factores con prueba reciente, doble aprobación y revocación. El [avance REC-05](history/PLAN_ACCION_AVANCE_REC05_2026-10-16.md) completa su experiencia y aceptación local: mensajes accesibles, tratamiento de respuestas perdidas, limpieza de secretos y contexto/marca configurables. La [guía de UX](RECOVERY_UX.md) recoge la matriz y sus límites.

El [avance MFA-01](history/PLAN_ACCION_AVANCE_MFA01_2026-10-18.md) selecciona e integra el motor especializado WebAuthn, centraliza el catálogo de factores y fija las ceremonias futuras en el [ADR 0015](adr/0015-webauthn-y-contrato-de-factores.md) y la [guía](WEBAUTHN.md). En ese incremento aún no se activaban alta ni login con passkeys. Sus 28 controles, verificados en fases tras recuperar Docker, comprueban 561 pruebas Java, 297 MariaDB, 95 Chromium estándar, 70 escenarios independientes y 72 módulos oficiales locales. El [análisis OIDC](history/OIDC_ANALISIS_2026-10-16.md) conserva comparaciones y límites.

El [avance MFA-02](history/PLAN_ACCION_AVANCE_MFA02_2026-10-18.md) completa persistencia, ceremonias de passkeys, evidencia MFA/SSO y recuperación limitada, según el [ADR 0016](adr/0016-passkeys-interactivas-y-recuperacion.md). Se verifican por fases 29 controles, 683 pruebas Java, 346 MariaDB y seis escenarios WebAuthn HTTPS, además de la batería OIDC y del portal.

El [avance BAS-05/SEC-01](history/PLAN_ACCION_AVANCE_BAS05_SEC01_2026-10-18.md) añade `verify.yml` (tests, cobertura 90%, SpotBugs y MariaDB en runners Linux en cada PR) y corrige el limitador: sin 429 global con la tabla llena, IP de cliente solo desde proxies de confianza y límite por cuenta. BAS-05 se cerró el 22 de octubre: main exige los checks de verificación, navegador, seguridad, PostgreSQL, imagen y e2e.

El [estado vivo](PLAN_ACCION_ESTADO.md) registra el recuento y el siguiente trabajo vigente; los avances fechados y el [backlog](plan/identity-action-backlog-2026-10-15.json) conservan la trazabilidad. OPS-05 se cerró con evidencia de carga, correo de aplicación y backup/restauración en staging ([informe 22-10](history/PLAN_ACCION_AVANCE_OPS05_2026-10-22.md)). OPS-06 cerró el dossier y el triage inicial, no una aceptación de release ([informe](history/PLAN_ACCION_AVANCE_OPS06_2026-10-22.md)). La suite local no constituye certificación OpenID; HA y autenticadores físicos mantienen sus aceptaciones propias.

Condiciones de trabajo:

- El producto está en preproducción. Se permiten cambios incompatibles y se actualiza `db/schema.sql` como esquema canónico para instalación nueva. No se construye una migración de datos legacy.
- Se preservan MFA, políticas, roles por aplicación, consentimiento, digests, cifrado, branding, personalización de claims y formato de access token por cliente → aplicación → global.
- Las extensiones no pueden sustituir controles del protocolo ni elevar privilegios fuera de su ámbito.
- Los scripts y configuración existentes se adaptan a la forja y entorno reales. El plan no ejecuta despliegues, borrados de bases reales, envíos a terceros ni solicitudes de certificación.

## 2. Resultado esperado y prioridades

| Prioridad | Significado |
| --- | --- |
| P0 | Base y corrección que condicionan el resto: contratos, sesiones, revocación y validación del perfil |
| P1 | Completar identidad, administración, consumo de APIs y aceptación operativa de una instancia |
| P2 | Escalado o ampliación estándar elegida por un caso de uso |
| P3 | Integración avanzada cuyo consumidor y requisitos deben identificarse |

S/M/L expresan esfuerzo relativo, no días ni fechas comprometidas. S es un cambio acotado; M afecta a un subsistema o integración; L es transversal y debe dividirse en cambios revisables. El calendario se estima después de BAS-01/BAS-02, cuando se conozcan las desviaciones reales y el entorno.

Los responsables del backlog son roles funcionales, no asignaciones a personas. Una misma persona puede asumir varios.

| Fase | Entrega | Inicio o dependencia principal |
| --- | --- | --- |
| F0 | Base de trabajo y contratos | Inicio |
| F1 | Sesiones, concesiones y revocación | Contratos F0 |
| F2 | Conformidad e interoperabilidad | Perfil F0; resultados de sesiones F1 |
| F3 | Recuperación y verificación de identidad | Revocación y outbox F1 |
| F4 | Passkeys y autenticación adicional | Identidad verificada y recuperación F3 |
| F5 | BFF del portal administrativo | Sesiones F1; cierre junto con step-up F4 |
| F6 | Integración de APIs consumidoras | Contratos F0/F1; consumidor independiente F2 |
| F7 | Operación y aceptación de despliegue | CI F0; cierre tras F2–F6 |
| F8 | Varias instancias | BFF, estado y staging F5/F7 |
| F9 | Ampliaciones por caso de uso | Perfil estable y caso de uso definido |

Las dependencias exactas son entre tareas. F2, preparación de F5, F6 y fundamentos de F7 pueden avanzar mientras se completan otros incrementos; su aceptación espera a las dependencias indicadas.

```mermaid
flowchart TD
  F0["F0: base y contratos"] --> F1["F1: sesiones y revocación"]
  F0 --> F2["F2: conformidad continua"]
  F0 --> F7["F7: operación"]
  F1 --> F3["F3: recuperación"]
  F3 --> F4["F4: passkeys y step-up"]
  F1 --> F5["F5: BFF"]
  F4 --> F5
  F1 --> F6["F6: biblioteca y APIs"]
  F2 --> F6
  F5 --> G2["G2: identidad y administración"]
  F6 --> G2
  F7 --> G3["G3: candidato de una instancia"]
  G2 --> G3
  G3 --> F8["F8: varias instancias"]
  F2 --> F9["F9: ampliaciones seleccionadas"]
```

## 3. Contratos que se fijan antes de programar

### 3.1. Modelo de sesión y concesión

El código actual de [AdminSessionService](../apps/auth-server/src/main/java/es/construk/authserver/service/AdminSessionService.java) lista filas de token filtrando la expiración del access token y revoca una fila. El [modelo Token](../apps/auth-server/src/main/java/es/construk/authserver/jpa/entity/Token.java) contiene además una expiración de refresh y un identificador de familia. SES-01 transforma esta diferencia en regresiones reproducibles, sin dar por demostrados efectos que aún no se han probado.

Modelo propuesto:

| Concepto | Responsabilidad y datos mínimos |
| --- | --- |
| Sesión OP/SSO | Usuario, autenticación real, estado, tiempos de creación/actividad/expiración, versión y causa de cierre |
| Binding OP/cliente | Relación con el RP y un sid opaco por cliente, consistente con sus ID tokens y logout |
| Concesión | Principal, cliente, recurso, scopes concedidos, origen, vida efectiva y estado |
| Familia de refresh | Concesión, expiración absoluta, estado, versión y coordinación de rotación/reutilización |
| Credencial emitida | Digest, familia/concesión, emisión, expiración y estado de esa credencial |
| Sesión BFF | Sesión RP propia, binding con el OP, tokens custodiados y protección CSRF |
| Transacción interactiva | Petición validada, sujeto, factores/consentimiento y consumo único; caducidad independiente |
| Etiqueta de dispositivo | Nombre y atributos informativos asociados a una sesión emitida por el servidor; no es una prueba de identidad |

La raíz de familia pasa a ser un agregado con vida propia. La limpieza de un access token caducado no debe eliminar la coordinación de una concesión renovable. Identificadores externos, IDs internos y sid no se confunden ni se derivan de un header manipulable.

Una concesión con offline_access puede continuar después de caducar la sesión del navegador. Esa caducidad normal y una revocación explícita son operaciones distintas con políticas documentadas.

### 3.2. Semántica de cierre

| Operación | Alcance propuesto |
| --- | --- |
| Revocar access token por protocolo | La credencial y los vínculos adicionales que establezca la política documentada de RFC 7009 |
| Revocar refresh o cerrar concesión | Toda su familia, incluidos descendientes; no se permite renovar después del commit |
| Cerrar un cliente/aplicación | Concesiones y bindings dentro del ámbito explícito de cliente/aplicación seleccionado |
| Cerrar un dispositivo/sesión OP | Sesión y concesiones asociadas que la operación declare; notificación a los RPs afectados |
| Cerrar todas las sesiones | Sesiones OP y concesiones del usuario, con invalidación de continuaciones y step-up |
| Recuperación de contraseña o factor comprometido | Revocación global definida por la política de identidad y notificación; nunca ampliación silenciosa de permisos |
| Deshabilitación administrativa global | Impedir nuevas autenticaciones/emisiones y revocar el alcance global autorizado |
| Caducidad normal de sesión navegador | Finalizar esa sesión; conservar concesiones offline válidas salvo política explícita |

Un app admin conserva únicamente el alcance de su aplicación. Modificar la identidad global o recuperar sus factores requiere permisos y evidencias propios. El cierre por aplicación debe distinguir appId, clientId y concesión, con confirmación visible.

El autoservicio verifica propiedad sobre el sujeto autenticado y no concede un rol administrativo para permitir consultar o cerrar sus propias sesiones. El acceso de un administrador a otro usuario usa permisos y alcance explícitos. Las nuevas rutas pueden separar ambas responsabilidades sin conservar aliases de las APIs antiguas.

El servicio de revocación se comparte entre administración, autoservicio, consentimiento, recuperación y protocolo. Las operaciones bloquean agregados en un orden determinista y auditan el alcance y motivo. Las notificaciones se envían después del commit mediante outbox.

### 3.3. Revocación y formato del token

- Para introspección, una revocación confirmada se observa en la siguiente comprobación posterior al commit, salvo la caché explícitamente permitida.
- El perfil administrativo propuesto exige estado vigente en el backend y no utiliza un JWT verificado solo localmente como garantía de revocación inmediata.
- Una API que valida JWT de forma local acepta su instantánea hasta expiración, con la tolerancia de reloj acordada. Para acotar antes ese plazo debe consultar estado o usar una estrategia de revocación probada.
- La caché de políticas y la de estado del token son independientes. Ninguna conserva grants después de su vida autorizada.
- BAS-04 fija las ventanas máximas por perfil. SES-06 y SDK-03 deben medirlas; no se promete una inmediatez que el consumidor no implementa.

### 3.4. Flexibilidad con invariantes protegidos

Se mantienen puntos de extensión para factores, políticas, claims y marca. Las políticas resueltas por ámbito deben ser validadas y observables. Identidad, audiencia, firma, tiempos, PKCE, nonce/state, consumo único, CSRF y separación de permisos permanecen protegidos.

El formato de acceso sigue resolviéndose por cliente → aplicación → global. ID token y refresh conservan sus tipos de protocolo. Un cambio de formato solo alcanza emisiones posteriores. Las capacidades nuevas no aparecen en Discovery hasta cerrar implementación y pruebas.

La primera decisión arquitectónica conserva el motor OIDC actual detrás de contratos claros. Una evaluación de otro motor estándar se realiza como trabajo acotado de equivalencia, si aporta valor, y no se mezcla con la corrección inicial de sesiones.

## 4. Fases y entregables

### F0. Base de trabajo y contratos

Responsabilidad propuesta: Backend, QA y plataforma. Prioridad: P0.

Preservar el trabajo local, obtener una ejecución nueva y acordar contratos antes de modificar persistencia. La integración de CI abarca los tres proyectos y conserva la configuración válida del portal.

| Tarea | Cambio | Prioridad | Tamaño | Depende de |
| --- | --- | --- | --- | --- |
| BAS-01 | Capturar una base de trabajo y reejecutar verificaciones | P0 | S | — |
| BAS-02 | Documentar arquitectura, entidades y fronteras de confianza | P0 | M | BAS-01 |
| BAS-03 | Coordinar CI y evidencias de los tres proyectos | P0 | M | BAS-01 |
| BAS-04 | Fijar invariantes de protocolo y resolución de políticas | P0 | M | BAS-02 |
| BAS-05 *(nueva)* | Ejecutar tests y gates de auth-server en cada pull request | P0 | S | BAS-01 |
| BAS-06 *(nueva)* | Hacer los runners de verificación independientes de Windows | P1 | M | BAS-05 |
| BAS-07 *(nueva)* | Incluir auth-e2e en el plan y mantener viva su matriz | P0 | S | BAS-05 |
| GOV-01 *(nueva)* | Configurar la forja y consolidar la documentación viva | P1 | S | BAS-01 |

Cierre de la fase:

- Base nueva identificada y contratos escritos; los resultados antiguos no se reutilizan como ejecución actual.
- CI conserva cobertura mínima de 90% de líneas y ramas y reporta fallos, omisiones y análisis incompletos.

### F1. Sesiones, concesiones y revocación

Responsabilidad propuesta: Backend y portal. Prioridad: P0.

Corregir la unidad de sesión visible al usuario y centralizar su revocación. Separar la vida de una concesión de la caducidad de su último access token. Añadir coordinación de logout sin hacer depender la seguridad local de la disponibilidad de un RP.

| Tarea | Cambio | Prioridad | Tamaño | Depende de |
| --- | --- | --- | --- | --- |
| SES-01 | Reproducir las limitaciones de listado y revocación | P0 | S | BAS-01 |
| SES-02 | Introducir agregados persistidos de sesión y concesión | P0 | L | BAS-02, SES-01 |
| SES-03 | Unificar revocación y estado efectivo de autorización | P0 | L | SES-02, BAS-04 |
| SES-04 | Exponer sesiones y dispositivos en API y portal | P0 | M | SES-03 |
| SES-05 | Coordinar logout mediante outbox y Back-Channel Logout | P1 | L | SES-03 |
| SES-06 | Cerrar la matriz de revocación y concurrencia | P0 | M | SES-03, SES-04 |
| SEC-01 *(nueva)* | Corregir el limitador de autenticación | P0 | S | BAS-04 |

Cierre de la fase:

- Listado y cierre reflejan concesiones renovables, familias y sesiones, con aislamiento y carreras probados en MariaDB.
- Back-Channel Logout se valida con un RP de prueba; la cola tolera caída, duplicados y recuperación sin deshacer la revocación.

### F2. Conformidad e interoperabilidad

Responsabilidad propuesta: IAM y QA. Prioridad: P0.

Contrastar el protocolo con la suite de OpenID Foundation y consumidores independientes. Iniciar la configuración del perfil tras F0; incorporar resultados y repetir los casos afectados en cada incremento.

| Tarea | Cambio | Prioridad | Tamaño | Depende de |
| --- | --- | --- | --- | --- |
| OID-01 | Preparar la suite oficial y fijar el perfil objetivo | P0 | M | BAS-04 |
| OID-02 | Probar RPs y resource servers independientes | P0 | M | OID-01, SES-03 |
| OID-03 | Corregir desviaciones y mantener capacidades coherentes | P0 | M | OID-01, SES-06 |
| OID-04 | Revalidar el perfil de la entrega final | P1 | M | OID-02, OID-03, BFF-04, SDK-04 |

Cierre de la fase:

- Requisitos del perfil y capacidades publicados con pruebas de suite oficial y consumidores externos a los validadores propios.
- La validación final vuelve a ejecutarse tras BFF/SDK; certificación solo se declara tras el procedimiento correspondiente.

### F3. Recuperación y verificación de identidad

Responsabilidad propuesta: Backend y portal. Prioridad: P1.

Ofrecer correo verificado, recuperación de contraseña y recuperación de factores con consumo atómico, entrega controlada y permisos de identidad global diferenciados de la administración de una aplicación.

| Tarea | Cambio | Prioridad | Tamaño | Depende de |
| --- | --- | --- | --- | --- |
| REC-01 | Entregar notificaciones seguras de identidad | P1 | M | SES-05 |
| REC-02 | Verificar correo y mantener su estado real | P1 | M | REC-01, SES-03 |
| REC-03 | Implementar recuperación segura de contraseña | P1 | L | REC-02, BAS-04 |
| REC-04 | Recuperar factores sin rebajar su garantía | P1 | L | REC-03 |
| REC-05 | Cerrar UX y pruebas de recuperación | P1 | M | REC-02, REC-03, REC-04 |

Cierre de la fase:

- Verificación y recuperación tienen propósito, sujeto, expiración, digest y consumo único; los mensajes públicos no enumeran cuentas.
- Cambiar correo/factor invalida retos afectados. Recuperar contraseña no elimina MFA; su reposición exige evidencia suficiente.

### F4. Passkeys y autenticación adicional

Responsabilidad propuesta: IAM y portal. Prioridad: P1.

Añadir passkeys mediante una implementación especializada y exigir garantía reciente para operaciones privilegiadas. Mantener correo/coordenadas como métodos configurables donde la política lo admita.

| Tarea | Cambio | Prioridad | Tamaño | Depende de |
| --- | --- | --- | --- | --- |
| MFA-01 | Seleccionar soporte WebAuthn y contrato de factores | P1 | M | BAS-02, REC-02 |
| MFA-02 | Enrolar y autenticar con passkeys | P1 | L | MFA-01, SES-03 |
| MFA-03 | Aplicar autenticación reciente a operaciones privilegiadas | P1 | L | MFA-02, REC-04 |
| MFA-04 | Validar passkeys, recuperación y acciones privilegiadas | P1 | M | MFA-03, REC-05 |

Cierre de la fase:

- Se prueban origen/RP ID, user verification, replay, credenciales sincronizadas y pérdida de factor.
- Step-up se comprueba en backend por acción y sesión; los claims reflejan lo realmente autenticado.

### F5. BFF del portal administrativo

Responsabilidad propuesta: Backend y portal. Prioridad: P1.

Usar el portal como RP con backend propio: tokens de acceso/refresh en servidor, sesión RP independiente y proxy de destinos acotados. El servidor sigue admitiendo otros clientes públicos Code+PKCE.

| Tarea | Cambio | Prioridad | Tamaño | Depende de |
| --- | --- | --- | --- | --- |
| BFF-01 | Diseñar la sesión RP y el cliente backend del portal | P1 | M | BAS-02, SES-03 |
| BFF-02 | Implementar login, sesión y proxy del BFF | P1 | L | BFF-01 |
| BFF-03 | Adaptar el portal y retirar el manejo de bearer propio | P1 | M | BFF-02, MFA-03 |
| BFF-04 | Validar logout, callbacks y carreras del portal | P1 | M | BFF-03, SES-05, MFA-04 |

Cierre de la fase:

- Access/refresh no se exponen al JavaScript del portal; autenticación y permisos sobreviven a recarga mediante sesión BFF.
- CSRF, callback, fijación de sesión, logout, back-channel y refresh concurrente tienen regresiones; se mantiene el resto de clientes públicos.

### F6. Integración de APIs consumidoras

Responsabilidad propuesta: Biblioteca y QA. Prioridad: P1.

Convertir auth-rs-lib en una integración de referencia para autenticar bearer y aplicar políticas, con límites de audiencia y caché explícitos. Aportar ejemplos que funcionen fuera del propio OP.

| Tarea | Cambio | Prioridad | Tamaño | Depende de |
| --- | --- | --- | --- | --- |
| SDK-01 | Definir modos bearer y contratos de integración | P1 | M | BAS-04, SES-03 |
| SDK-02 | Implementar validación bearer segura | P1 | L | SDK-01 |
| SDK-03 | Resolver authorities y cachés sin ampliar permisos | P1 | M | SDK-02 |
| SDK-04 | Publicar ejemplos y pruebas de consumo independientes | P1 | M | SDK-03, OID-02 |

Cierre de la fase:

- Las APIs rechazan ID tokens, refresh tokens y audiencias/algoritmos incorrectos; la política de caché tiene un límite verificable.
- Al menos un consumidor de cada modo funciona fuera del proceso OP y ejerce aislamiento y fallos de red.

### F7. Operación y aceptación de despliegue

Responsabilidad propuesta: Plataforma, backend y QA. Prioridad: P1.

Preparar artefactos, configuración, observabilidad, rotación, limpieza y restauración para una entrega operable. Coordinar pruebas de staging y actualizar el inventario vivo de riesgos.

| Tarea | Cambio | Prioridad | Tamaño | Depende de |
| --- | --- | --- | --- | --- |
| OPS-01 | Preparar despliegue reproducible de staging | P1 | M | BAS-03, SES-03 |
| OPS-02 | Añadir métricas, alertas y auditoría operativa | P1 | M | OPS-01 |
| OPS-03 | Rotar claves, secretos y material de cifrado | P1 | L | OPS-01 |
| OPS-04 | Implementar limpieza y retención seguras | P1 | M | OPS-03, SES-02 |
| OPS-05 | Validar entorno, carga, contingencias y restauración | P1 | L | OPS-01, REC-05, BFF-04, SDK-04 |
| OPS-06 | Cerrar aceptación y actualizar documentación viva | P1 | M | OPS-02, OPS-03, OPS-04, OPS-05, OID-04 |
| REL-01 *(nueva)* | Versionar y publicar releases de auth-server | P1 | S | BAS-05 |

Cierre de la fase:

- Staging reproduce los límites relevantes de producción; se ensayan alertas, rotación, limpieza y restauración.
- Artefactos, controles de seguridad, runbooks, objetivos medidos y riesgos residuales permiten evaluar una entrega.

### F8. Varias instancias

Responsabilidad propuesta: Plataforma y backend. Prioridad: P2.

Habilitar varias instancias solo después de validar estado y consumo de operaciones entre nodos. Compartir HttpSession y límites se acompaña de coordinación persistida/CAS de los pasos sensibles.

| Tarea | Cambio | Prioridad | Tamaño | Depende de |
| --- | --- | --- | --- | --- |
| CLU-01 | Compartir sesiones y límites con aislamiento | P2 | L | OPS-01, SES-02, BFF-02 |
| CLU-02 | Hacer atómicos los pasos de autorización entre nodos | P2 | L | CLU-01, SES-03 |
| CLU-03 | Ejecutar pruebas de dos nodos y pérdida de instancia | P2 | L | CLU-02, MFA-04, BFF-04, OPS-05 |

Cierre de la fase:

- Dos nodos alternados, sin afinidad necesaria, conservan consumo único, revocación y límites compartidos.
- Pérdida de nodo o infraestructura compartida no resucita sesiones ni activa permisos por fallback.

### F9. Ampliaciones por caso de uso

Responsabilidad propuesta: IAM e integraciones. Prioridad: P2/P3.

Activar cada ampliación por un consumidor y perfil concretos. Todas tienen backlog de implementación y aceptación; su necesidad y orden se fijan al incorporarlas al alcance de una entrega.

| Tarea | Cambio | Prioridad | Tamaño | Depende de |
| --- | --- | --- | --- | --- |
| EXT-01 | Añadir client_credentials para identidades de servicio | P2 | L | OID-03, SDK-02 |
| EXT-02 | Autenticar clientes con private_key_jwt | P2 | M | OID-03, OPS-03 |
| EXT-03 | Incorporar Pushed Authorization Requests | P2 | M | EXT-02, OID-03 |
| EXT-04 | Ofrecer subjects pairwise por sector | P2 | L | OID-03, SES-05 |
| EXT-05 | Formalizar Resource Indicators para consumidores externos | P2 | M | OID-03, SDK-04 |
| EXT-06 | Negociar algoritmo y claims adicionales por cliente | P2 | M | OID-03, OPS-03 |
| EXT-07 | Evaluar e implementar DPoP para un consumidor definido | P3 | L | OID-03, SDK-04 |
| EXT-08 | Federar autenticación con proveedores empresariales | P3 | L | REC-05, MFA-03, OID-03 |
| EXT-09 | Provisionar usuarios y grupos mediante SCIM | P3 | L | EXT-01, REC-02, SES-03 |

Cierre de la fase:

- Cada módulo identifica consumidor, perfil, amenazas, contrato y pruebas; está desactivado hasta cerrar su aceptación.
- Federación, SCIM o DPoP no se añaden como cambios genéricos sin validar vinculación de identidades, ámbitos y extremos consumidores.

EXT-05 se completó el 23 de octubre de 2026 mediante [auth-server #53](https://github.com/construk/auth-server/pull/53). Se implementa un perfil acotado de Resource Indicators RFC 8707 con una URI absoluta por token, asignación exacta al cliente y binding a través de autorización, canje y refresh. Se mantiene compatibilidad para audiencias abstractas existentes; no se implementan múltiples recursos ni alias URI-audiencia. JDK 25 `clean verify` registró 906 tests (0 fallos/errores, 5 omitidos), con 95,32 % de líneas y 90,05 % de ramas. Véase el [informe EXT-05](history/EXT05_RESOURCE_INDICATORS_2026-10-23.md).

EXT-06 se implementa mediante [auth-server #54](https://github.com/construk/auth-server/pull/54). El cliente elige `id_token_signed_response_alg` dentro del catálogo respaldado por claves activas, publicadas, válidas y compatibles; la firma nunca cae a otro algoritmo y vuelve a comprobar la clave al emitir. Discovery publica la disponibilidad real. Se admite el parámetro OIDC `claims` para un catálogo acotado de claims opcionales, con allowlist por cliente, consentimiento por destino, calificadores de valor, filtrado de claims ausentes y preservación de `sub` y los claims de protocolo. JDK 25 `clean verify` registró 936 tests (0 fallos/errores, 5 omitidos), con 95,17 % de líneas y 90,03 % de ramas. El [informe EXT-06](history/EXT06_ALGORITHM_CLAIMS_2026-10-23.md) documenta el perfil y la evidencia. No se desplegó el servicio ni se publicó una release; la siguiente tarea es EXT-07.

## 5. Primer incremento ejecutable

La primera entrega es **G1: sesiones coherentes**. Incluye 9 tareas:

| Orden | Trabajo | Resultado revisable |
| --- | --- | --- |
| 1 | BAS-01 | Base de fuentes y resultados nuevos, preservando los cambios existentes |
| 2 | BAS-02 y BAS-04 | ADR, entidades, contratos API, permisos e invariantes |
| 3 | BAS-03 | Gate coordinado y evidencias reproducibles |
| 4 | SES-01 | Regresiones que revelan el problema antes de corregirlo |
| 5 | SES-02 | Esquema canónico, agregados y fixtures |
| 6 | SES-03 | Una implementación de revocación usada por los caminos actuales |
| 7 | SES-04 | API y portal con concesiones/sesiones reales y cierre por ámbito |
| 8 | SES-06 | Pruebas positivas/negativas, aislamiento y carreras OPAQUE/JWT |

Se divide en cambios revisables: contratos/regresiones; persistencia; servicio unificado; API/portal; aceptación. El incremento debe cerrar un recorrido utilizable, no quedarse en entidades nuevas sin consumidores.

Criterio mínimo del incremento: un usuario ve una concesión renovable aunque su access token haya caducado, puede cerrarla, la renovación posterior falla, otra sesión permitida continúa y la carrera entre cierre/renovación no deja un descendiente válido. El mismo resultado se comprueba por API, MariaDB y navegador.

SES-05, REC-01, REC-02, REC-03, REC-04, REC-05 y los incrementos locales OID-01/OID-02/OID-03 ya están completados según sus dependencias, mientras BAS-03 y G1 conservan su aceptación registrada de forja, no revalidada en MFA-02. REC-01/02/03/04/05 y MFA-01/02 están completadas localmente; MFA-03 continúa con step-up vinculado a operaciones privilegiadas. La preparación de CI, observabilidad y consumidores puede avanzar por sus dependencias exactas.

## 6. Decisiones que se resuelven al iniciar

| Decisión | Propuesta inicial | Cuándo se necesita |
| --- | --- | --- |
| Perfil y certificación OIDC | Partir de Code+PKCE con registro previo y elegir el perfil oficial por sus requisitos reales | BAS-04 / OID-01 |
| Motor de protocolo | Conservar inicialmente el actual con contratos y regresiones | BAS-02 |
| Revocación administrativa | Consultar estado vigente; explicitar límites de caché en otras APIs | BAS-04 |
| Garantía de acciones sensibles | Autenticación reciente y passkey con user verification; recuperación no debe rebajar ese objetivo | REC-04 / MFA-01 / MFA-03 |
| Arquitectura del portal | BFF con cookie y sesión RP separadas del OP | BFF-01 |
| Despliegue inicial | Una instancia hasta aceptar G4 para varios nodos | OPS-01 / CLU-01 |
| CI, issuer de staging y gestor de secretos | Usar los del entorno real; registrar configuración y acceso necesarios | BAS-03 / OPS-01 |
| SMTP de aceptación | Buzón de pruebas controlado y autorizado, con límites de envío | REC-01 / OPS-05 |
| SLO, carga y recuperación | Acordar carga de referencia, p95/p99, ventana de revocación, RTO y RPO con datos medidos | BAS-04 / OPS-05 |
| Funciones F9 | Seleccionar consumidor y beneficio antes de activar cada módulo | Inicio del módulo |

Estos requisitos de entorno no impiden diseñar o probar con fixtures las partes independientes. La implementación externa solo se ejecuta cuando existe configuración y autorización para esa operación concreta.

## 7. Cambios de datos, APIs y compatibilidad

- Actualizar `db/schema.sql`, índices y fixtures en cada incremento de persistencia. Verificar creación vacía y validación Hibernate con MariaDB.
- Sustituir contratos antiguos de sesión en servidor, portal, ejemplos y checker de endpoints conjuntamente. No añadir aliases temporales sin consumidor real.
- Proteger permisos de identidad compartida y ámbitos de administración por aplicación en todos los endpoints, no solo en la UI.
- Versionar payloads persistidos en sesión y eventos de outbox. Rechazar versiones no interpretables de forma controlada.
- Los nuevos caminos de recuperación, passkeys, BFF y provisión incorporan límites, auditoría y respuestas de error desde su primera entrega.
- `client_credentials` usa un principal de servicio independiente del usuario: no crea personas ficticias, no hereda roles personales y exige grant, scopes y audiencia autorizados. El scope debe solicitarse explícitamente; el token no crea una concesión de usuario ni emite ID/refresh tokens. EXT-05 formaliza una URI de recurso por token; múltiples recursos y el mapeo de URI a audiencias abstractas no están implementados.
- Pairwise requiere consistencia de identidad entre tokens, UserInfo, logout y APIs. No se reutiliza un ID interno como alias que anule su privacidad.
- SCIM exige decidir el ámbito organizativo si existe multitenencia: una aplicación y una organización no son equivalentes.

## 8. Definición de terminado y verificación

Cada tarea de implementación se cierra cuando:

1. Su criterio de aceptación y el caso positivo están comprobados.
2. Las pruebas negativas verifican también ausencia de emisión, mutación y exposición indebidas.
3. Cambios de autorización/persistencia incluyen aislamiento y concurrencia con MariaDB; cambios de flujo incluyen navegador.
4. Los errores esperables de entrada, dependencia y caducidad tienen respuesta controlada, sin capturas genéricas que oculten un fallo interno como dato inválido.
5. Pasan los gates del componente y los contratos cruzados afectados. Se conservan 90% de líneas y ramas del servidor sin rebajar el umbral ni introducir exclusiones para aprobar.
6. Documentación y evidencias identifican revisión, runtime, alcance, pruebas ejecutadas, omisiones y limitaciones.
7. No se ha anunciado en metadata una capacidad pendiente ni registrado secretos en artefactos.

Secuencia base de aceptación, adaptada al incremento. Es la misma en local (Linux o macOS) y en
los runners self-hosted Linux; los repositorios hermanos se esperan junto a este (`../portal-admin`,
`../auth-rs-lib`):

```bash
# Se conserva el log completo como evidencia privada y se captura el exit code.
scripts/verify_security.sh --database --secrets --frontend
# Después de clean verify; evitar otro clean que borre los informes anteriores.
scripts/verify_browser.sh
scripts/verify_browser.sh --passkeys
# Pruebas del recolector de resultados:
python3 -m unittest discover -s scripts/tests
# Tras navegador y portal real, recopilar los resultados con su log real:
python3 scripts/collect_security_evidence.py --portal-test-log ruta/al/log-del-runner.log
```

En Windows siguen disponibles los equivalentes `scripts/*.ps1` con los mismos pasos.

Además se ejecuta `npm run e2e` en portal-admin con `PORTAL_TEST_SERVER=true`, usando su runtime declarado y restaurando después la variable de entorno. El modo simulado cubre manipulaciones del OP y el modo real integra servidor y administración; sus omisiones deliberadas se registran por separado. Los cambios del proxy/desarrollo añaden `npm run e2e:dev`.

Los runners del servidor y del portal que invoquen Maven no compilan simultáneamente el mismo directorio target. No se amplía o repite toda la batería sin un cambio, fallo o preocupación pendiente que lo justifique. Los resultados antiguos no sustituyen una ejecución para el código modificado.

La suite oficial, la prueba con RP independiente y el staging HTTPS tienen informes propios. Una red externa inaccesible marca ese control como pendiente o fallido, nunca como aprobado.

## 9. Puertas de aceptación

| Puerta | Requisitos | Qué permite afirmar |
| --- | --- | --- |
| G1 | BAS-01 a BAS-05, BAS-07; SES-01 a SES-04, SES-06 y SEC-01 | Sesiones, concesiones y revocación coherentes con pruebas |
| G2 | SES-05, OID-03, REC-05, MFA-04, BFF-04 y SDK-04 | Identidad, administración y consumo de APIs reforzados |
| G3 | G1 + G2 + OPS-06, REL-01 y GOV-01 | Candidato evaluable para despliegue de una instancia |
| G4 | G3 + CLU-03 | Candidato evaluable para varias instancias |
| Cada módulo F9 | Sus dependencias y criterios individuales | Únicamente la ampliación concreta cerrada y documentada |

Una puerta es una aceptación técnica con evidencia; no despliega ni publica por sí sola. F9 no bloquea G3 si sus capacidades permanecen fuera del alcance anunciado. G3 no acredita HA. La certificación y la aplicabilidad ASVS se declaran solo conforme a sus procedimientos y evidencias.

## 10. Riesgos de implementación que se comprueban

| Riesgo | Medida y prueba |
| --- | --- |
| JWT local sigue siendo criptográficamente válido tras revocar | Perfil online para acciones sensibles; ventana explícita y prueba en consumidores |
| Refresh concurrente resucita un grant | Estado y bloqueo de concesión/familia; pruebas de carrera antes y después de revocar |
| Cerrar SSO rompe concesiones offline válidas o deja otras sin control | Semántica de cierre por ámbito y pruebas de caducidad normal frente a revocación explícita |
| Recuperación se convierte en un bypass de MFA | Factores y recuperación con garantía equivalente; roles globales separados de app admin |
| Añadir BFF confunde autenticación OP y autorización RP | Cookies, sesiones, audiencias y validación de permisos separadas |
| Back-channel o correo falla después de revocar | Outbox transaccional, retries acotados, expiración, idempotencia y alertas |
| Redis compartido conserva carreras de una JVM | Consumo persistido/CAS y pruebas reales con dos nodos |
| Rotación o limpieza invalida claves/datos antes de tiempo | Retención por vida efectiva, versión de clave y restauración ensayada |
| Un módulo opcional altera claims o concede ámbitos ajenos | Registro de capacidades, claims protegidos y matriz de permisos negativa |
| Evidencia histórica se confunde con aceptación actual | Fecha/revisión en cada informe y backlog vivo separado |

## 11. Referencias y trazabilidad

Los criterios concretos de cada tarea y sus dependencias están en el [backlog JSON](plan/identity-action-backlog-2026-10-15.json). Las tareas comenzaron en `planned`; el avance distingue `completed`, `in_progress` y `planned` con evidencia y trabajo restante. G1 permanece abierta hasta completar todos sus requisitos.

La selección del perfil y el procedimiento de certificación siguen las herramientas de [OpenID Foundation](https://openid.net/certification/). El contrato de identidad se contrasta con [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html). Revocación y coordinación RP usan [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html) y [Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html).

El diseño BFF se contrasta con *OAuth 2.0 for Browser-Based Applications* del IETF OAuth WG ([borrador](https://datatracker.ietf.org/doc/draft-ietf-oauth-browser-based-apps/)) y el [ADR 0018](adr/0018-bff-portal-sesion-rp.md); los factores con [WebAuthn](https://www.w3.org/TR/webauthn-3/). Las ampliaciones de autenticación de cliente y PAR tienen referencias propias: [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html) y [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126.html). Las recomendaciones de seguridad OAuth se contrastan con [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html).

El [informe OIDC](history/OIDC_HARDENING_2026-10-08.md), la [configuración](OIDC_CONFIGURATION.md), la [operación](OPERATIONS.md) y el [programa de seguridad](security/SECURITY_PROGRAM.md) sirven como contexto. Los documentos históricos no se sobrescriben con resultados nuevos ni se usan para reabrir incidencias que ya fueron corregidas.

## 12. Revisión del 18 de octubre de 2026

Revisión del plan contra el código de los cuatro repositorios (auth-server en `edd03a3`, portal-admin, auth-rs-lib 0.1.1-SNAPSHOT y auth-e2e). Las secciones anteriores solo cambian donde se marca *(nueva)* o *(añadido 2026-10-18)*. Los contenidos del plan original siguen válidos; lo que sigue son huecos y errores que el plan no cubría.

### 12.1. Hallazgos

| # | Hallazgo | Evidencia | Gravedad | Tarea |
| --- | --- | --- | --- | --- |
| 1 | Los tests de auth-server no se ejecutan en CI. El único workflow construye la imagen con `-DskipTests`; el gate de 90% de JaCoCo y SpotBugs solo corre en el runner local de Windows. Un PR puede fusionarse rompiendo tests. | `.github/workflows/image.yml` (`clean package -DskipTests`); no existe `verify.yml` | Alta | BAS-05 |
| 2 | El limitador falla cerrado para todos: con 10.000 claves activas en un minuto devuelve 429 a cualquier clave nueva, incluidos `/token` e `/introspect`. Basta con variar IP o ruta para denegar el servicio a todos los usuarios. | `AuthenticationRateLimitFilter.allow()`: `if (buckets.size() >= MAX_BUCKETS) return false;` | Alta | SEC-01 |
| 3 | La clave del limitador es `getRemoteAddr()` con `forward-headers-strategy: none`. Detrás del proxy de producción todos los usuarios comparten un único contador (20 logins/minuto para todo el sistema) y la auditoría registra la IP del proxy. | `AuthHandlers.ip()`, `application.yml` | Alta en cuanto haya proxy | SEC-01, OPS-01 |
| 4 | auth-e2e no forma parte del plan y su matriz está desfasada: `versions.yml` fija auth-server `sha-239c839`, anterior a la migración a Java 25. El bump solo se dispara con releases y auth-server nunca ha publicado una (versión `0.0.0`). | `auth-e2e/versions.yml`, `auth-e2e/.github/workflows/bump.yml`, `pom.xml` | Media | BAS-07, REL-01 |
| 5 | Los runners de aceptación son PowerShell con rutas `C:/Dev/...`, mientras la forja usa runners self-hosted Linux. BAS-03 no puede cerrarse en la forja real sin equivalentes. | `scripts/verify*.ps1`, apartados 1 y 8 | Media | BAS-06 |
| 6 | No hay endpoints de salud ni métricas: sin Actuator, el HEALTHCHECK consulta Discovery, que no comprueba la base de datos, las claves ni la outbox. | `Dockerfile`, `pom.xml` | Media | OPS-02 (ampliada) |
| 7 | La forja no protege la calidad: sin checks obligatorios en main, borrado automático de ramas desactivado, ramas sobrantes, sin `SECURITY.md` ni `CODEOWNERS`; Actions no puede crear PRs en auth-rs-lib. | Configuración de GitHub | Media | GOV-01 |
| 8 | La documentación crece por acumulación: 15 informes `PLAN_ACCION_AVANCE_*` y 5 revisiones OIDC fechadas, y el estado actual hay que reconstruirlo leyendo el apartado 1. | `docs/` | Baja | GOV-01 |
| 9 | La referencia "RFC 10017" para el diseño BFF debe comprobarse; el documento de referencia habitual es *OAuth 2.0 for Browser-Based Applications* (IETF OAuth WG). | Apartado 11 | Baja | BFF-01 |

### 12.2. Cambios en la secuencia

1. **Antes de MFA-01**: BAS-05 y SEC-01. Ambos son pequeños, y el resto del plan (passkeys, BFF, SDK) se apoya en que CI detecte regresiones. G1 incorpora BAS-05, BAS-07 y SEC-01 porque sin ellos "sesiones coherentes" no se puede afirmar en la forja real.
2. **En paralelo**: BAS-07 y GOV-01, que son configuración y no tocan el modelo.
3. **BAS-06** cierra BAS-03: el gate coordinado se ejecuta en los runners Linux con los mismos pasos que en local.
4. **REL-01** antes de OPS-01: staging despliega versiones, no SHAs sueltos, y cada combinación validada queda en una etiqueta de auth-e2e.
5. OPS-01 depende ahora también de SEC-01: un staging detrás de proxy con el limitador actual daría resultados de carga falsos.

### 12.3. Observaciones sin tarea propia

- La outbox reintenta un `RuntimeException` del handler sin registrar la causa (`OutboxDispatcher.dispatch`). Conviene registrar al menos la clase de la excepción y el tipo de evento con un identificador correlacionable, dentro de OPS-02.
- `catch (Exception e)` en `JwtService` y `AdminKeyService` envuelve errores de configuración de claves como `IllegalStateException`/500 genérico. Cumple el punto 4 del apartado 8 solo si el mensaje identifica la clave (kid) sin exponer material; revisar en OPS-03.
- auth-rs-lib son cinco clases (políticas por endpoint con caché de 5 minutos). F6 es, en la práctica, una reescritura, y SDK-01 debería decidir si la biblioteca se apoya en `spring-boot-starter-oauth2-resource-server` en lugar de validar por su cuenta.
- El portal guarda el estado OIDC en `sessionStorage`. Es aceptable hasta BFF-03, pero refuerza que F5 no debe posponerse tras F6.


## 13. Revisión del 26 de octubre de 2026

Resumen: el alcance técnico del plan está entregado y las puertas G1, G2 y G4 tienen todos sus requisitos completos; G3 solo espera a REL-01 (decisión de Cons) y GOV-01 (ajuste en GitHub). El plan midió tareas, no producto: quedan pantallas del portal simuladas, la matriz ASVS sin clasificar, 176 observaciones SAST diferidas y ningún consumidor real. Los siguientes pasos (R0 a R4) están en la [hoja de ruta](HOJA_DE_RUTA.md), que sustituye a «Siguiente tarea: EXT-07».
