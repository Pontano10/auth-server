# Método de desarrollo con IA

Cómo se trabaja con Claude en este repositorio. Adaptado del método de STARGOLD: **todo el contexto permanente vive en el repo** y los mensajes que se escriben son de 2–6 líneas.

## Piezas

| Pieza | Función |
|---|---|
| [`CLAUDE.md`](../../CLAUDE.md) | Super prompt permanente: misión, fuentes de verdad, decisiones firmes de Cons, panel de expertos, entrada de otros proyectos, calidad, protocolo, Git y despliegue, definición de hecho. |
| [`docs/plan/estado.md`](../plan/estado.md) | Punto de reanudación (≤ 20 líneas). Cada sesión empieza aquí. |
| [`docs/HOJA_DE_RUTA.md`](../HOJA_DE_RUTA.md) | Única lista de trabajo pendiente y decisiones de Cons. |
| [`docs/plan/entradas/`](../plan/entradas/README.md) | Lo que piden otros proyectos (STARGOLD, Gestión…), con trazabilidad. |
| [`docs/plan/decisiones-por-defecto.md`](../plan/decisiones-por-defecto.md) | Dudas que la IA resolvió con la opción más segura; Cons las confirma cuando quiera. |
| [`docs/plan/deuda-pruebas.md`](../plan/deuda-pruebas.md) | Pruebas aplazadas al siguiente hito. |
| `.claude/commands/` | `/siguiente-tarea` (alias `/siguiente-slice`), `/atender-entrada <proyecto>`, `/estabilizar`. |
| `.claude/agents/` | Revisores `revisor-seguridad`, `revisor-tecnico`, `revisor-contratos`, `revisor-ux`, que se lanzan en `/estabilizar`. |
| Skill `modern-web-guidance` | Guías web actuales para todo trabajo de front/UX (ver abajo). |

## Front/UX con modern-web-guidance

Todo trabajo de interfaz (portal `apps/portal-admin` y páginas alojadas de login, consentimiento, MFA, invitaciones, etc. en `apps/auth-server/src/main/resources/static/`) usa la skill **modern-web-guidance** ([GoogleChrome/modern-web-guidance](https://github.com/GoogleChrome/modern-web-guidance)), que da las prácticas web actuales de Chrome para HTML, CSS y JS de cliente. **No aplica a backend** (Java, SQL, configuración).

| Momento | Qué se hace |
|---|---|
| `/siguiente-tarea` (y `/siguiente-slice`) con front, **antes de codificar** | Invocar la skill o, si no está disponible, `npx -y modern-web-guidance@latest search "<caso>"` (p. ej. «accessible form validation», «dialog focus», «passkey sign-in») y `retrieve <id>` de las guías que encajen. Aplicarlas respetando las decisiones del repo (Angular del portal, CSP estricta, ES/EN, WCAG 2.2 AA, marca por aplicación). |
| Al terminar esa tarea | `npx -y modern-web-guidance@latest legacy-scan <archivos tocados> --json`; corregir lo que afecte a accesibilidad, seguridad o compatibilidad; el resto, a `deuda-pruebas.md` o a la hoja. Citar en el PR las guías aplicadas. |
| `/estabilizar` con cambios de interfaz | `legacy-scan` de `apps/portal-admin/src` y de `static/`, contraste de los cambios con las guías y salida entregada a `revisor-ux`. Se corrige lo grave y medio. |
| `/atender-entrada` | Si una necesidad trae front, se marca en la hoja para que la tarea aplique la skill. |

Si una guía choca con una decisión firme (§3 de `CLAUDE.md`) o con la CSP del servidor, manda la decisión del repo y se anota en `decisiones-por-defecto.md`. Sin red, se sigue sin la skill y se dice en el PR.

## Prompts habituales

- Tarea concreta de la hoja: `/siguiente-tarea P2.12` (o sin argumento: la de mayor prioridad desbloqueada).
- Necesidades de otro proyecto: `/atender-entrada stargold`, o en lenguaje natural: «Implementa las tareas de `../stargold/docs/plan/tareas-auth-server.md` siguiendo el CLAUDE.md y la hoja de ruta de este repo, con commits directos y push.»
- Antes de desplegar: `/estabilizar`; el despliegue lo pide Cons con «Despliega».

## Dos modos de integrar

- **Nube / hilo de proyecto:** rama `claude/…`, un PR agrupado, CI verde y Claude fusiona el suyo.
- **Local con «commits directos y push»:** `git pull --rebase`, commits pequeños, push. `main` tiene protecciones: si rechaza el push, se usa una rama y un único PR; nunca se evade la protección. Detalle en `CLAUDE.md` §9.

## Qué cambia respecto a STARGOLD y por qué

| STARGOLD | Auth Server | Motivo |
|---|---|---|
| Sin CI; verificación local y `/estabilizar` en hitos | CI obligatoria en cada PR; local proporcional | Es un servicio de seguridad con consumidores reales; la CI ya existe y es la puerta |
| Versión semver por slice | `0.1.0-SNAPSHOT` hasta que Cons publique | Decisión de Cons: 0.1.0 aplazada |
| Backlog de slices numerados | Hoja de ruta P1/P2/P3 + entradas de otros proyectos | Ya existe y es la única lista vigente |
| Tareas para auth-server vistas desde fuera | Registro de entradas aquí | El servidor decide cómo encajan con sus decisiones firmes |

## Buenas prácticas de consumo

Una tarea por sesión; rutas en vez de contenido pegado; logs filtrados a errores; pruebas afectadas en local y el resto a la CI; modelo y esfuerzo justos (esfuerzo `high` por defecto); no esperar a la CI en bucle: el evento del PR despierta la sesión.

Más pautas de consumo en [uso-eficiente.md](uso-eficiente.md).
