# Entradas de custodia

- **Origen (solo lectura):** `../custodia/docs/dudas.md` (Q-11) y `../custodia/docs/plan/estado.md`, versión revisada: `5101063` · 03-12-2026.
- **Consumidor:** aplicación `CUSTODIA` (servidor de recursos que valida JWT con audiencia `CUSTODIA`), clientes `custodia-admin`, `custodia-consola`, `custodia-humo-a`, `custodia-humo-b` y `custodia-residencia`. **Contacto/decide:** Cons.

| Id origen | Necesidad | Prioridad declarada | Bloquea allí | Estado aquí | Hoja de ruta / PR | Notas del contraste con el código |
|---|---|---|---|---|---|---|
| Q-11 | Aplicación `CUSTODIA`, audiencia `CUSTODIA`, scope de máquina `custodia`, tokens JWT; un cliente `client_credentials` por aplicación consumidora | Alta | Primera integración real (Residencia) y despliegue | **Entregada** (03-12-2026) | [custodia.json](../../../config/apps/custodia.json) · [guía](../../TRANSFERENCIA_CONFIGURACION.md#documentos-de-aplicaciones-consumidoras) | **Solo configuración y prueba; sin código nuevo.** El `client_credentials` ya emite `at+jwt` con `aud` = la única audiencia asignada, `scope` pedido y `sub` = `client_id`, que es lo que comprueba custodia. Aplicado en el VPS con SQL equivalente y copia previa. |
| D-042 | Cliente de la consola `custodia-consola`: `authorization_code` con PKCE y `client_credentials` | Media | Consola web de custodia | **Entregada** (03-12-2026) | mismo PR | Cualquier persona con cuenta en auth-server puede iniciar sesión en la consola (no hay roles en `CUSTODIA`): la autorización la hace custodia, y la consola sigue desactivada en el VPS hasta que Cons decida quién la usa. |

## Cierre de una entrada

- [x] «Hecho cuando» del origen cumplido y probado (`ConfigTransferApiTest` y token real del VPS)
- [x] Guía en `docs/` al día (sin capacidad nueva: `capabilities.json` no cambia)
- [x] Prueba de acceso cruzado: un cliente de custodia no obtiene `openid` ni `users.read`
- [x] Fila actualizada con PR y commit; aviso a Cons para el proyecto origen
