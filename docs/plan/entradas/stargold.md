# Entradas de STARGOLD (marketplace B2B)

- **Origen (solo lectura):** `../stargold/docs/plan/tareas-auth-server.md`, versión de 16-11-2026 (base `dae1767` de auth-server).
- **Consumidor:** aplicación `marketplace` (cliente confidencial del BFF, PKCE, audiencia `marketplace-api`). Perfil de carga: ~80 inicios de sesión simultáneos año 1, ~2 500 año 3 (ADR 0013 de STARGOLD).
- **Criterio del origen:** cada tarea es una **capacidad activable por aplicación, apagada por defecto**, con auditoría, pruebas y documentación.

| Id | Necesidad | Prioridad | Bloquea en STARGOLD | Estado aquí | Hoja de ruta | Contraste con el código (a verificar al atender) |
|---|---|---|---|---|---|---|
| AS-1 | Registro abierto por aplicación (alta + verificación de correo + continuar `authorize`; límites por IP y correo, anti-enumeración, gancho anti-bots, términos con versión) | Alta | Lanzamiento abierto; hasta entonces, alta por invitación | Nueva | Propuesta: P2.13 | `CAPACIDADES_IMPLEMENTADAS.md` dice que hoy no hay registro abierto; reutilizar verificación de correo, límites por ámbito e invitaciones |
| AS-2 | Eventos salientes de ciclo de vida de usuario (webhook firmado HMAC, reintentos desde outbox: bloqueado, desbloqueado, eliminado, correo cambiado/verificado) | Media | Reflejar bloqueos y bajas sin esperar al siguiente login | Nueva | Propuesta: P2.14 (alinear con P3.7 CAEP sin bloquear) | Patrón existente: outbox de Back-Channel Logout y envío de auditoría por HTTP |
| AS-3 | API de administración para clientes de máquina (scopes `users.block`, `users.sessions.revoke`, `users.read`, solo usuarios de su aplicación, actor = `client_id`) | Media | `IdentityProviderPort` desde el backoffice | Nueva | Propuesta: P2.15 | Hoy `/admin/**` exige roles de usuario; ver `PERMISOS_ADMINISTRADORES.md` y `CLIENT_CREDENTIALS.md` |
| AS-4 | Contrato de step-up para clientes (valores de `acr`, `max_age`/`prompt=login`, `acr_values`, «contraseña + código por correo» como requisito por aplicación) + guía `STEP_UP_PARA_CLIENTES.md` y e2e | Alta | S02 (mandato), S18 (IBAN, abonos) | Nueva | Sin fila: es documentación + el hueco del factor concreto | Existe reautenticación, niveles L1–L3 y claims (ADR 0017, `SESSION_SECURITY.md`); falta verificar el factor combinado |
| AS-5 | Aplicación `marketplace` como configuración exportable oficial + siembra de desarrollo + cliente *first-party* sin consentimiento (DP-29 de STARGOLD) + lista permitida de Back-Channel Logout en desarrollo (DP-30) | Alta | Walking skeleton (ya funciona con una siembra propia de STARGOLD) | Nueva | Sin fila: usa `TRANSFERENCIA_CONFIGURACION.md` | La lista permitida del logout está limitada a IP de Cloudflare (ver `BACKCHANNEL_LOGOUT.md`) |
| AS-6 | Varias instancias y capacidad: completar P2.12 y medir con el perfil del marketplace; publicar dimensionamiento | Media | Escalón E2 de STARGOLD | Nueva | **P2.12** (ya existe) + `PRUEBAS_DE_CARGA.md` | Hay entorno de carga (`deploy/carga`, `tests/carga`) |
| AS-7 | Aislamiento entre aplicaciones: nota de decisión (qué comparte un usuario entre apps de la misma instalación) | Baja | Decisión A8 de STARGOLD | Nueva | **P3.3** (aislamiento de cuentas) | Solo análisis documental; la cuenta es única en el servidor por la decisión de una sola contraseña por usuario |

## Observaciones para quien atienda esta entrada

- AS-4 y AS-5 son las de mayor prioridad y menor riesgo: empezar por ahí. AS-1 es la de más diseño (anti-abuso y enumeración); proponer variante antes de codificar y anotar valores por defecto en `decisiones-por-defecto.md`.
- Agrupar en el menor número de PR posible (AS-4 + AS-5 + AS-7 como primera tanda; AS-1 aparte por tamaño; AS-2 + AS-3 juntas, comparten esquema de eventos y scopes de máquina).
- AS-6 depende de P2.12, que a su vez espera un consumidor con exigencia de alta disponibilidad: STARGOLD lo es en su escalón E2.
