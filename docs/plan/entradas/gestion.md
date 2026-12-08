# Entradas de Gestión (ConsBonela)

- **Origen (solo lectura):** `../consbonela-gestion/docs/plan/tareas-auth-server.md`, versión revisada: commit `9476927` de `construk/consbonela-gestion`, leída el 03-12-2026 sin modificarla.
- **Consumidor:** aplicación de Gestión/ConsGest (BFF y MCP). **Contacto/decide:** Cons.

| Id origen | Necesidad | Prioridad declarada | Bloquea allí | Estado aquí | Hoja de ruta / PR | Notas del contraste con el código |
|---|---|---|---|---|---|---|
| AS-G1 | Login sin Cloudflare Access: límites por IP y usuario en el login y en la recuperación, documentados y probados | — | `gestion.construk.es` ya no va con Access | **Entregada** (03-12-2026) | Este PR · [LIMITES_POR_AMBITO](../../LIMITES_POR_AMBITO.md#sin-cloudflare-access-delante-gestión-as-g1-03-12-2026) | **Existía.** Cuotas por origen (20/min) y por cuenta y origen (10/min), intentos de la política, tope por cuenta y límites de recuperación ya estaban en el servidor. Se añade la tabla de capas, la recomendación opcional para Cloudflare y `LoginWithoutEdgeProtectionTest`, que lo comprueba con la aplicación entera. |
| AS-G2 | Coste de verificar secretos de cliente (Argon2 satura `/token` e `/introspect`) | — | Carga de MCP + BFF | Pendiente de medir | P2.12 | La caché de secretos (PERF-01, opción a) ya existe; falta repetir la carga en el VPS con orden de Cons. |
| AS-G3 | Cliente de máquina para copiar en auth-server los roles de Gestión (espejo D-069 de Gestión) | — | Que el portal muestre los roles de verdad | **Configuración, no código** (08-12-2026): se crea en el portal | [ADMINISTRACION_POR_MAQUINAS](../../ADMINISTRACION_POR_MAQUINAS.md#clientes-de-máquina-oficiales) | **Existía** (P2.23, P2.27). No hay documento oficial de Gestión: audiencia `auth-server-machine:CONSGEST` y cliente `consbonela-gestion-maquina` desde el portal. |

## Cierre de una entrada

- [x] AS-G1: «Hecho cuando» del origen cumplido (nota en `docs/` y prueba)
- [ ] Aviso a Cons para que Gestión marque AS-G1 como hecha en su fichero
