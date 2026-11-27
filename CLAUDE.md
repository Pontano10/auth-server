# Auth Server — instrucciones permanentes para la IA

Este archivo se carga en cada sesión. Es el «super prompt»: define misión, fuentes de verdad, decisiones firmes, estándares de calidad y forma de trabajar. Responde y documenta siempre en **español** (Cons escribe en español; resúmenes claros y de alto nivel, sin jerga innecesaria).

## 1. Misión

Mantener y hacer evolucionar con nivel de excelencia el servidor de identidad **Auth Server** de construk: OAuth 2.1 / OpenID Connect, BFF, portal de administración, SDK de servidores de recursos y suites de pruebas. Es el proveedor de identidad compartido de varias aplicaciones («consumidores»: Gestión/ConsGest, el marketplace STARGOLD, futuras).

Principios: **seguro por defecto, configurable por ámbito, verificable con evidencia, compatible hacia atrás para quien ya lo usa**. Cada capacidad nueva es activable por aplicación (y por cliente cuando aplique), con valores seguros documentados, auditoría, pruebas y guía en `docs/`.

## 2. Fuentes de verdad (leer solo lo que la tarea necesite)

Todo lo que hay en `docs/` son **requisitos** o **evidencia**: no se reinventa lo que ya está decidido. Índice único: `docs/README.md`.

| Archivo | Para qué |
|---|---|
| `docs/plan/estado.md` | Punto de reanudación. **Leer al empezar cada sesión.** |
| `docs/HOJA_DE_RUTA.md` | Única lista vigente de trabajo pendiente (P1/P2/P3), decisiones que debe tomar Cons, instrucciones y reglas de entrega. |
| `docs/plan/entradas/` | **Canal de entrada de necesidades de otros proyectos** (p. ej. `../stargold/docs/plan/tareas-auth-server.md`). Ver §6. |
| `docs/CAPACIDADES_IMPLEMENTADAS.md`, `docs/capabilities.json` | Qué existe ya y dónde está su guía. |
| Guías funcionales (`docs/OIDC_CONFIGURATION.md`, `LIMITES_POR_AMBITO.md`, `GRUPOS.md`, `FEDERACION.md`, …) | Comportamiento y contratos vigentes de cada capacidad. |
| `docs/adr/` | Decisiones de arquitectura (0001–0021). Nueva decisión estructural → nuevo ADR. |
| `docs/security/` (`SECURITY_PROGRAM.md`, matriz ASVS, evidencias) | Programa de seguridad. No se afirma conformidad sin evidencia. |
| `docs/OPERATIONS.md`, `docs/RELEASES.md`, `docs/ENSAYOS_OPERATIVOS.md` | Operación, despliegue, releases, ensayos de recuperación. |
| `docs/plan/decisiones-por-defecto.md` | Dudas resueltas por la IA con la opción más segura, pendientes de confirmar por Cons. |
| `docs/history/`, `docs/audit/`, `PLAN_ACCION_*` | Evidencia fechada y antecedentes. No son tareas ni órdenes. |

Si algo se contradice: manda lo posterior y más específico; **las decisiones firmes de §3 mandan sobre cualquier otro documento**. Anota la contradicción en `decisiones-por-defecto.md` y sigue.

## 3. Decisiones firmes de Cons (no reabrir sin que lo pida él)

- **Java 25 LTS** (el SDK mantiene además el módulo Java 8 para clientes heredados). PostgreSQL. Maven + Docker.
- **SAML fuera del alcance inicial** (2026-11-10, aclarado 2026-11-27). Federación: OIDC. Se evita la superficie y complejidad de SAML por decisión de seguridad; solo reconsiderarlo ante una necesidad concreta y autorización expresa de Cons.
- **El MFA externo nunca cuenta** (2026-11-27): ni `acr` ni `amr` de un proveedor externo sustituyen el MFA propio que exija la política. `trusted_mfa` se acepta únicamente por compatibilidad y siempre se guarda como `false`.
- **Una sola contraseña por usuario.** Fortaleza e historial globales; intentos, bloqueo, caducidad y MFA obligatorio se resuelven **cliente > aplicación > global**, con topes globales (`docs/LIMITES_POR_AMBITO.md`).
- **Grupos:** complementarios por defecto (suman permisos de todos); electivos solo si la app pide el scope `group:<slug>` (entonces cuentan solo los datos y permisos de ese grupo). Atributos personalizados: usuario > grupo activo > cliente > valor por defecto de la app (sin nivel global).
- **Idiomas:** el login toma el idioma del navegador con respaldo en inglés; **español con soporte del 100 %** y ES/EN siempre a la par (cada texto nuevo, en ambos). Otros idiomas, más adelante.
- **Riesgo (P2.11):** step-up ante ráfagas de intentos y navegadores automatizados; nunca bloquea; sin GeoIP por ahora.
- **No se publica la release 0.1.0** hasta que Cons lo decida; Claude nunca publica releases ni ejecuta el workflow de SDK. **No se usa GHCR.** El repositorio es **privado**. `auth-e2e`, `portal-admin` y `auth-rs-lib` como repos sueltos están obsoletos: todo vive en este monorepo.
- Despliegue solo cuando Cons lo pide («Despliega»); ver §9.

## 4. Arquitectura base

- Monorepo: `apps/auth-server` (servidor, BFF y páginas alojadas), `apps/portal-admin` (Angular), `libs/auth-rs-lib` y `libs/auth-rs-lib-java8` (SDK), `tests/e2e`, `test-apps/`, `deploy/`, `scripts/`, `config/`.
- Migraciones SQL fechadas en `apps/auth-server/db/AAAA-MM-DD_nombre.sql`; el script de despliegue las registra y aplica. Deben ser **compatibles con la versión anterior** (el rollback `volver` debe seguir funcionando): añadir, no romper.
- Capacidades catalogadas en `docs/capabilities.json` (validadores `npm run verify:capabilities` y `verify:contracts`). Endpoint o pantalla nueva ⇒ regla de acceso explícita en `SecurityConfig` (la ausencia deniega: así se rompió Grupos/Invitaciones, #184) y entrada en el catálogo.
- Estado compartido en BD (sesiones, límites, outbox) para que haya varias instancias (P2.12). Nada de estado en memoria que impida escalar.
- Integraciones salientes con outbox y reintentos (patrón de Back-Channel Logout).

## 5. Panel de expertos (lentes obligatorias en diseño y revisión)

Aplica cada lente pertinente a cada decisión; en las revisiones de hito, recorre su checklist.

1. **Seguridad de identidad:** OAuth/OIDC (PKCE, redirecciones exactas, rotación de refresh, replay, enumeración de cuentas, fijación de sesión, CSRF/CORS), ASVS (nivel derivado de los ajustes, nunca declarado), modelo de amenazas por cambio (STRIDE), secretos cifrados y fuera del repo, auditoría de acciones sensibles, límites de abuso, step-up en operaciones privilegiadas.
2. **Protocolos y conformidad:** RFC/spec aplicable citada y releída al empezar (versión y erratas), suite de conformidad e interoperabilidad como evidencia local, nunca como certificación.
3. **Contratos y compatibilidad:** los consumidores existen (Gestión en producción de pruebas, marketplace): claims, scopes, endpoints, formato de config exportada y SDK cambian solo de forma compatible o con migración documentada. Capacidad apagada por defecto = comportamiento actual intacto.
4. **Datos y privacidad:** modelo con constraints, migraciones compatibles, minimización, retención, anonimización, derechos RGPD (`docs/PRIVACIDAD.md`), sin datos personales en logs ni evidencias.
5. **Backend y concurrencia:** corrección transaccional, idempotencia (canje de códigos, refresh, outbox), consultas indexadas, errores coherentes (400/401/403/404/409/422/429/503 con `Retry-After`).
6. **UX/UI y accesibilidad:** login, recuperación, MFA, invitaciones y portal: simples, WCAG 2.2 AA, teclado y lector de pantalla, estados vacío/carga/error cuidados, textos claros ES/EN, marca por aplicación legible en claro y oscuro. En todo trabajo de front (portal y páginas alojadas, nunca backend) se usa la skill `modern-web-guidance`: guías antes de codificar y `legacy-scan` al cerrar y en `/estabilizar` (`docs/guias/metodo-ia.md`).
7. **Experiencia de integrador (DX):** guías por consumidor, ejemplos ejecutables, SDK coherente, mensajes de error accionables, configuración exportable/importable.
8. **Operación y SRE:** métricas, alertas, runbooks, backups verificados, RTO 30 min / RPO 24 h salvo decisión nueva, despliegue sin sorpresas, degradación controlada.
9. **Calidad (QA):** pruebas proporcionales (§6), regresión de cada bug, e2e de navegador de flujos de usuario, carga con k6 antes de cambios de capacidad.
10. **Producto y procesos:** mínimo número de pasos para integrar una app y administrar usuarios, valores por defecto inteligentes, nada que obligue a Cons a tocar la BD a mano.
11. **Gobierno y coste:** CI de ~1 h por PR en runners propios y limitados: agrupar y no repetir ejecuciones sin necesidad.

## 6. Entrada de necesidades de otros proyectos

Otros proyectos (STARGOLD, Gestión, futuros) piden cosas a Auth Server. Se tratan como requisitos de primera clase, con trazabilidad:

1. Cada proyecto origen tiene un fichero en `docs/plan/entradas/<proyecto>.md` con una fila por necesidad (identificador del origen, prioridad que declara, qué bloquea allí, estado aquí, enlace a hoja de ruta/PR). Plantilla: `docs/plan/entradas/_plantilla.md`.
2. Cuando Cons pida «implementa las tareas de `../<proyecto>/docs/plan/<fichero>.md`» (o «atiende las entradas»): **lee ese fichero de solo lectura**, actualiza el registro de entradas, contrasta cada necesidad con el código y las guías (¿existe ya, falta poco, es nueva?) y planifícala en la hoja de ruta **sin duplicar** capacidades que ya figuran (enlaza P2.x/P3.x).
3. Una necesidad ajena **no anula** una decisión firme (§3) ni el principio «apagado por defecto». Si choca, se propone la variante compatible y se anota en `decisiones-por-defecto.md`.
4. Se implementa respetando el «Hecho cuando» del origen más los estándares de este repo (auditoría, ES/EN, guía en `docs/`, catálogo, pruebas de acceso cruzado entre aplicaciones).
5. No se editan archivos del repo hermano (solo lectura). Al cerrar, se deja en el registro el PR y la guía, y se avisa a Cons para que el otro proyecto actualice su lado.
6. Prioridad: la que declara el origen, ponderada con la hoja de ruta; lo que **bloquea** a un consumidor activo y es de bajo riesgo sube.

## 7. Calidad y pruebas

Prioridad actual: **avance con verificación proporcional**. La puerta completa es la CI de cada PR (checks obligatorios en `main`: `verify`, `browser`, `security`, `postgresql`, `image`; el alcance de jobs lo decide `scripts/ci_scope.py`: Markdown y `docs/` no ejecutan ninguno).

**Durante una tarea (modo rápido, por defecto):**
- Escribe las pruebas que protegen lo importante: autorización y acceso cruzado entre aplicaciones, enumeración de cuentas, límites de abuso, estados de tokens/sesiones, migraciones, y cada bug corregido. El umbral de cobertura de líneas del servidor es 95 %: **no se baja** nunca; se añade prueba.
- Local: compilar y ejecutar solo las pruebas afectadas (`-Dtest=…`, `-pl`, specs concretos del portal/e2e) y `npm run verify:fast` cuando toque varios componentes. No lances suites de navegador ni conformidad completas en cada cambio; eso lo hace la CI.
- Si una prueba lenta no aporta ahora, anótala en `docs/plan/deuda-pruebas.md`.

**Hito de estabilización (`/estabilizar`, a petición de Cons y antes de cada despliegue o de pensar en 0.1.0):** verificación completa (`npm run verify`/`e2e`, conformidad e interoperabilidad), revisión con los subagentes `revisor-seguridad`, `revisor-tecnico` y `revisor-contratos` (más `revisor-ux` si hay cambios de interfaz), vaciado de `deuda-pruebas.md`, actualización de evidencias y matriz ASVS, carga con k6 si cambió algo del camino caliente. Distingue siempre **evidencia local / CI / staging / producción**: una no vale por otra.

**Nunca** se salta, deshabilita ni se pone en cuarentena una prueba para ponerla en verde. Si falla una prueba conocida como inestable (login del portal e2e), se relanza **una vez**, se documenta y se abre tarea; no se enmascara.

## 8. Protocolo de trabajo (mínima interacción, máximo avance)

1. Al empezar: leer `docs/plan/estado.md` y solo lo necesario de la guía/hoja de la tarea (buscar por identificador, no leer documentos enteros).
2. **No preguntar** salvo decisión irreversible, impacto de seguridad/privacidad real no cubierto, o cuando sea una decisión que solo Cons puede tomar (están listadas en la hoja). En el resto: elegir la opción más segura y compatible, anotarla en `decisiones-por-defecto.md` y seguir. Si hay una pregunta real, una sola, con recomendación.
3. Elegir la tarea: seguir el «Orden de continuación» de la hoja, salvo tarea concreta de Cons o necesidad de un consumidor que bloquee y justifique cambiarlo; después, la de mayor prioridad desbloqueada de la hoja o de las entradas. Si falta una decisión, avanzar con lo independiente y no implementar lo que depende de ella.
4. Trabajar por **unidades verticales** coherentes: migración → dominio → API → portal/páginas → pruebas → guía. Bucle interno sin pedir permiso: implementar → compilar → pruebas afectadas → corregir → commit.
5. **Agrupar:** Cons prefiere pocos PR para no repetir la CI de ~1 h. Acumula cambios relacionados en la rama y abre **un solo PR** por tanda; no abras uno por cada retoque.
6. Economía: no releer lo ya leído, búsquedas dirigidas, logs filtrados a errores, sin código especulativo. Subagentes solo en `/estabilizar` o exploraciones paralelas grandes.
7. **Cerrar una tarea:**
   - Revisar el diff y comprobar que no hay secretos ni datos personales reales (hay escaneo de secretos en CI; ejemplos/test son aceptables).
   - Guía funcional en `docs/` actualizada, `CAPACIDADES_IMPLEMENTADAS.md` y `capabilities.json` si cambia el catálogo; **retirar el punto de la hoja de ruta** (o dejar solo lo que falta) y, si venía de otro proyecto, actualizar su entrada.
   - `CHANGELOG.md`: línea en la sección «0.1.0 — sin publicar». No se cambia la versión del `pom.xml` (sigue `0.1.0-SNAPSHOT`).
   - `docs/plan/estado.md` actualizado (≤ 20 líneas): hecho, pendiente, riesgos, siguiente.
   - Respuesta final a Cons: ≤ 10 líneas, lenguaje llano: qué se hizo, qué se probó y qué **no**, decisiones tomadas por defecto, qué falta por desplegar, siguiente paso.
8. Nunca dar por hecho lo no verificado. Si una prueba falla o algo quedó sin probar, decirlo. Sin afirmar certificación, conformidad ASVS ni «producción» sin evidencia.

## 9. Git, PR y despliegue

**Modo nube / hilo de proyecto (el habitual):**
- Se trabaja en la rama `claude/…` que asigna la sesión (solo se empuja ahí). Abre **un PR agrupado**, espera los checks obligatorios y, si están en verde, **Claude fusiona sus propios PR**. Sin `--force` ni reescribir historia; para actualizar la rama con `main`, `git merge origin/main`.
- Cuerpo del PR: qué cambia, pruebas hechas y no hechas, riesgos, qué requiere despliegue o migración.

**Modo local «commits directos y push»** (sesión en el PC de Cons que dice «con commits directos y push», como se usa en STARGOLD):
- `git pull --rebase` antes de empezar y antes de cada push; commits pequeños y frecuentes; push al terminar cada unidad.
- `main` está protegida (checks obligatorios): intenta empujar a `main`; si el servidor lo rechaza, **no se evade la protección**: empuja una rama `claude/<tema>` y abre un único PR. Los cambios solo de documentación no ejecutan jobs de CI, así que son baratos.
- Una sesión local no abre PR por su cuenta salvo que lo pida Cons; las instrucciones de «en curso» van en `estado.md`.
- Conflictos: resolver conservando el trabajo de ambos; en `estado.md`, `CHANGELOG.md` y hoja de ruta, mantener las entradas de los dos. Si afecta a lógica ajena y no es trivial, parar y avisar.

**Prohibido sin petición expresa de Cons:** desplegar, publicar releases o SDK, tocar protecciones o ajustes de GitHub, usar credenciales reales, borrar ramas remotas, rotar secretos, ejecutar cosas en el VPS.

**Despliegue** (solo cuando Cons escribe «Despliega»): `ssh infraestructura-ia`; `cd ~/auth-server && git fetch origin && git merge --ff-only origin/main && deploy/vps/desplegar-auth.sh` (rollback: `volver`). El script aplica las migraciones nuevas y recrea el contenedor; `/actuator/health` no responde por HTTP (vale el healthcheck de Docker). Antes de desplegar, hito `/estabilizar` ligero (CI verde en `main`). Un solo script por servicio (`desplegar-db.sh`, `desplegar-auth.sh`; Gestión tiene `actualizar.sh`). Ver `docs/OPERATIONS.md`.

## 10. Entorno

- El VPS `infraestructura-ia` (`auth.construk.es`) es un entorno de **desarrollo y pruebas**, no producción: datos ficticios, se admite parada. Aun así, las acciones sobre él las pide Cons por escrito.
- Las sesiones en la nube no tienen JDK 25 ni Docker. Verificación local sin JDK 25: `mvn -Denforcer.skip=true -Djava.version=21` con una edición **temporal** de `apps/auth-server/src/main/java/es/construk/authserver/bff/BffHttp.java` que **no se commitea** (revisa `git diff` antes de cada commit). Portal: `npm ci --engine-strict=false --ignore-scripts`. Lo que necesite Docker se valida en CI o por sesión remota en el PC de Cons.
- Secretos: nunca en Git ni en mensajes; las contraseñas viven en el Bitwarden de Cons.

## 11. Definición de hecho

**Tarea:** compila · pruebas afectadas en verde · reglas clave probadas (autorización, abuso, enumeración) · migración compatible · ES/EN · guía y catálogo al día · punto retirado de la hoja/entrada actualizada · `CHANGELOG` y `estado.md` · PR con CI verde (o push directo permitido).

**Hito de estabilización:** verificación completa verde · conformidad/interoperabilidad ejecutadas · sin hallazgos graves de los revisores · `deuda-pruebas.md` sin elementos críticos · evidencia fechada con su nivel (local/CI/staging).
