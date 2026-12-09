# Historial de ensayos de carga

Generado por `tests/carga/registrar.mjs`; no editar a mano (las notas van con `--nota`).
Procedimiento y criterios en [docs/PRUEBAS_DE_CARGA.md](../../../docs/PRUEBAS_DE_CARGA.md).

| Ensayo | Commit | Perfil | Modo | Escala | PCs | Pet./s | Fallos | p95 login | p95 token | p95 refresco | p95 introsp. | CPU máx. | Saturación | Veredicto |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [2026-11-25-humo-x1](2026-11-25-humo-x1.json) | d68d118 | humo | capacidad | 1 | 1 | 2.2 | 0 % | 782.4 | 341.3 | 312.3 | 235.1 | 166 % | min 0: token_refresco p95 312.3 ms, introspeccion p95 235.1 ms | no cumple |
| [2026-11-25-mkt80-x1](2026-11-25-mkt80-x1.json) | d68d118 | marketplace 80 | capacidad | 1 | 1 | 1.2 | 0 % | 689.9 | 626.4 | 621.9 | – | 231 % | min 0: token_codigo p95 588.8 ms, token_refresco p95 328 ms | no cumple |
| [2026-11-25-mkt2500-x1](2026-11-25-mkt2500-x1.json) | d68d118 | marketplace 2500 | capacidad | 1 | 1 | 8.1 | 28.2 % | 6516.7 | 1803.7 | 2892 | – | 382.5 % | min 0: 1.9 % de fallos | no cumple |
| [2026-11-25-humo-x2](2026-11-25-humo-x2.json) | d68d118 | humo ×2 | capacidad | 1 | 1 | 2.2 | 0 % | 1336.4 | 388.9 | 387.5 | 337.6 | 161 % | min 0: token_refresco p95 387.5 ms, introspeccion p95 337.6 ms | no cumple |
| [2026-11-25-mkt2500-x2](2026-11-25-mkt2500-x2.json) | d68d118 | marketplace 2500 ×2 | capacidad | 1 | 1 | 11.9 | 19 % | 6915.2 | 2404.7 | 2898.3 | – | 1013.5 % | min 0: 2 % de fallos | no cumple |
| [2026-11-25-mkt2500-x3](2026-11-25-mkt2500-x3.json) | d68d118 | marketplace 2500 ×3 | capacidad | 1 | 1 | 16.3 | 14.1 % | 6857.9 | 2573.2 | 4296.1 | – | 1814.7 % | min 0: login p95 3356.4 ms, mfa p95 1357.5 ms, token_codigo p95 2456.3 ms, token_refresco p95 959.9 ms, userinfo p95 374.8 ms | no cumple |
| [2026-11-28-humo-x1](2026-11-28-humo-x1.json) | a4f9605 | humo | capacidad | 1 | 1 | 2.2 | 0 % | 462.8 | 190.5 | 79 | 382.4 | 167.2 % | min 1: introspeccion p95 382.4 ms | no cumple |
| [2026-11-28-mkt80-x1](2026-11-28-mkt80-x1.json) | a4f9605 | marketplace 80 | capacidad | 1 | 1 | 1.2 | 0 % | 702.9 | 423.5 | 231.4 | – | 202.3 % | min 0: token_codigo p95 576.8 ms | no cumple |
| [2026-11-28-mkt2500-x1](2026-11-28-mkt2500-x1.json) | a4f9605 | marketplace 2500 | capacidad | 1 | 1 | 21.4 | 1.6 % | 7787.5 | 598.8 | 494.8 | – | 356.5 % | min 0: login p95 6781.9 ms, mfa p95 4705.3 ms, token_codigo p95 3677.4 ms, token_refresco p95 605.9 ms, userinfo p95 264.7 ms | no cumple |
| [2026-11-28-humo-x2](2026-11-28-humo-x2.json) | a4f9605 | humo ×2 | capacidad | 1 | 1 | 2.2 | 0 % | 1764.3 | 711.4 | 546.1 | 330 | 192.8 % | min 1: login p95 1764.3 ms, token_codigo p95 711.4 ms, token_refresco p95 546.1 ms, introspeccion p95 330 ms, userinfo p95 541.8 ms | no cumple |
| [2026-11-28-mkt2500-x2](2026-11-28-mkt2500-x2.json) | a4f9605 | marketplace 2500 ×2 | capacidad | 1 | 1 | 23.7 | 0.7 % | 6050.2 | 393.7 | 824.3 | – | 1104.5 % | min 0: login p95 3869.9 ms, mfa p95 770.8 ms, token_codigo p95 1406.9 ms, token_refresco p95 2546.6 ms, userinfo p95 359.9 ms | no cumple |
| [2026-11-28-mkt2500-x3](2026-11-28-mkt2500-x3.json) | a4f9605 | marketplace 2500 ×3 | capacidad | 1 | 1 | 25.5 | 0 % | 1959.4 | 247.3 | 303.1 | – | 1212 % | min 0: login p95 1663.8 ms, token_codigo p95 1363.1 ms, token_refresco p95 708.8 ms | no cumple |
| [perf02-escalonada](perf02-escalonada.json) |  | escalonada | capacidad | 1 | 1 | 140.6 | 34.7 % | 12980.9 | 533.7 | 5771.5 | 7405.2 | 208.1 % | x1: introspeccion p95 632.5 ms | informativo |

Latencias en ms. CPU en % de un núcleo, sumando todas las instancias (200 % = los 2 núcleos de una instancia). «marketplace 2500 ×2»: perfil del marketplace con 2 500 personas simultáneas y 2 instancias.

## Comparación con el ensayo anterior equivalente

- **2026-11-28-humo-x1** frente a 2026-11-25-humo-x1: login 782.4 → 462.8 ms (-41 %); token_codigo 341.3 → 190.5 ms (-44 %); token_refresco 312.3 → 79 ms (-75 %); ⚠️ introspeccion 235.1 → 382.4 ms (+63 %); admin_usuarios 176.9 → 56.2 ms (-68 %).
- **2026-11-28-mkt80-x1** frente a 2026-11-25-mkt80-x1: mfa 276 → 166.8 ms (-40 %); token_codigo 626.4 → 423.5 ms (-32 %); token_refresco 621.9 → 231.4 ms (-63 %); userinfo 43.8 → 28.3 ms (-35 %).
- **2026-11-28-mkt2500-x1** frente a 2026-11-25-mkt2500-x1: token_codigo 1803.7 → 598.8 ms (-67 %); token_refresco 2892 → 494.8 ms (-83 %).
- **2026-11-28-humo-x2** frente a 2026-11-25-humo-x2: ⚠️ login 1336.4 → 1764.3 ms (+32 %); ⚠️ token_codigo 388.9 → 711.4 ms (+83 %); ⚠️ token_refresco 387.5 → 546.1 ms (+41 %); ⚠️ userinfo 114.3 → 541.8 ms (+374 %).
- **2026-11-28-mkt2500-x2** frente a 2026-11-25-mkt2500-x2: mfa 5191.7 → 1408.4 ms (-73 %); token_codigo 2404.7 → 393.7 ms (-84 %); token_refresco 2898.3 → 824.3 ms (-72 %); userinfo 242.1 → 107.6 ms (-56 %).
- **2026-11-28-mkt2500-x3** frente a 2026-11-25-mkt2500-x3: login 6857.9 → 1959.4 ms (-71 %); mfa 5055.5 → 201.7 ms (-96 %); token_codigo 2573.2 → 247.3 ms (-90 %); token_refresco 4296.1 → 303.1 ms (-93 %); userinfo 310.9 → 72 ms (-77 %).

## Notas

- **2026-11-25-humo-x1**: VPS, 1 instancia
- **2026-11-25-mkt80-x1**: VPS, 1 instancia
- **2026-11-25-mkt2500-x1**: VPS, 1 instancia
- **2026-11-25-humo-x2**: VPS, 2 instancias
- **2026-11-25-mkt2500-x2**: VPS, 2 instancias
- **2026-11-25-mkt2500-x3**: VPS, 3 instancias
- **2026-11-28-humo-x1**: VPS, 1 instancia, pool 20, cerrojos 9
- **2026-11-28-mkt80-x1**: VPS, 1 instancia, pool 20, cerrojos 9
- **2026-11-28-mkt2500-x1**: VPS, 1 instancia, pool 20, cerrojos 9
- **2026-11-28-humo-x2**: VPS, 2 instancias, pool 20, cerrojos 9
- **2026-11-28-mkt2500-x2**: VPS, 2 instancias, pool 20, cerrojos 9
- **2026-11-28-mkt2500-x3**: VPS, 3 instancias, pool 20, cerrojos 9
- **perf02-escalonada**: PERF-02 pool aparte 18+2
