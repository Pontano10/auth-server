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
| [pc-01-base](pc-01-base.json) |  | escalonada | capacidad | 1 | 1 | 138.4 | 16.6 % | 16398.6 | 411.5 | 9624 | 11735.4 | 210.6 % | x1: introspeccion p95 282.6 ms | informativo |
| [pc-02-holgura](pc-02-holgura.json) |  | escalonada | capacidad | 1 | 1 | 113.5 | 4.1 % | 29310.2 | 16328.9 | 17764.7 | 20457.3 | 216.8 % | x1: introspeccion p95 160.1 ms | informativo |
| [pc-03-cache1h](pc-03-cache1h.json) |  | escalonada | capacidad | 1 | 1 | 140.3 | 16.6 % | 15690.8 | 302.2 | 8996.6 | 10859 | 203.2 % | x1: introspeccion p95 129.2 ms | informativo |
| [pc-04-cerrojos](pc-04-cerrojos.json) |  | escalonada | capacidad | 1 | 1 | 119.1 | 3 % | 30389.1 | 16001.1 | 15452.8 | 21045.6 | 202 % | x1: introspeccion p95 211.2 ms | informativo |
| [pc-05-hilos48](pc-05-hilos48.json) |  | escalonada | capacidad | 1 | 1 | 71.8 | 23.8 % | 58597.1 | 15202.8 | 49153.6 | 59998.2 | 208.7 % | x1: introspeccion p95 160.7 ms | informativo |
| [pc-06-heap75](pc-06-heap75.json) |  | escalonada | capacidad | 1 | 1 | 118.7 | 3.2 % | 28168 | 17101.1 | 15967.4 | 20985.4 | 200.5 % | x1: introspeccion p95 174 ms | informativo |
| [pc-07-4cpu](pc-07-4cpu.json) |  | escalonada | capacidad | 1 | 1 | 148.2 | 34.3 % | 14266.6 | 601.4 | 3848.3 | 4254 | 342.3 % | x1: introspeccion p95 149.1 ms | informativo |
| [pc-08-2instancias](pc-08-2instancias.json) |  | escalonada ×2 | capacidad | 1 | 1 | 144.7 | 19 % | 28600.2 | 5496 | 5553.1 | 7883.5 | 407.1 % | x1: introspeccion p95 176.8 ms | informativo |

Latencias en ms. CPU en % de un núcleo, sumando todas las instancias (200 % = los 2 núcleos de una instancia). «marketplace 2500 ×2»: perfil del marketplace con 2 500 personas simultáneas y 2 instancias.

## Comparación con el ensayo anterior equivalente

- **2026-11-28-humo-x1** frente a 2026-11-25-humo-x1: login 782.4 → 462.8 ms (-41 %); token_codigo 341.3 → 190.5 ms (-44 %); token_refresco 312.3 → 79 ms (-75 %); ⚠️ introspeccion 235.1 → 382.4 ms (+63 %); admin_usuarios 176.9 → 56.2 ms (-68 %).
- **2026-11-28-mkt80-x1** frente a 2026-11-25-mkt80-x1: mfa 276 → 166.8 ms (-40 %); token_codigo 626.4 → 423.5 ms (-32 %); token_refresco 621.9 → 231.4 ms (-63 %); userinfo 43.8 → 28.3 ms (-35 %).
- **2026-11-28-mkt2500-x1** frente a 2026-11-25-mkt2500-x1: token_codigo 1803.7 → 598.8 ms (-67 %); token_refresco 2892 → 494.8 ms (-83 %).
- **2026-11-28-humo-x2** frente a 2026-11-25-humo-x2: ⚠️ login 1336.4 → 1764.3 ms (+32 %); ⚠️ token_codigo 388.9 → 711.4 ms (+83 %); ⚠️ token_refresco 387.5 → 546.1 ms (+41 %); ⚠️ userinfo 114.3 → 541.8 ms (+374 %).
- **2026-11-28-mkt2500-x2** frente a 2026-11-25-mkt2500-x2: mfa 5191.7 → 1408.4 ms (-73 %); token_codigo 2404.7 → 393.7 ms (-84 %); token_refresco 2898.3 → 824.3 ms (-72 %); userinfo 242.1 → 107.6 ms (-56 %).
- **2026-11-28-mkt2500-x3** frente a 2026-11-25-mkt2500-x3: login 6857.9 → 1959.4 ms (-71 %); mfa 5055.5 → 201.7 ms (-96 %); token_codigo 2573.2 → 247.3 ms (-90 %); token_refresco 4296.1 → 303.1 ms (-93 %); userinfo 310.9 → 72 ms (-77 %).
- **pc-01-base** frente a perf02-escalonada: ⚠️ login 12980.9 → 16398.6 ms (+26 %); token_codigo 533.7 → 411.5 ms (-23 %); ⚠️ token_refresco 5771.5 → 9624 ms (+67 %); ⚠️ introspeccion 7405.2 → 11735.4 ms (+58 %); ⚠️ userinfo 126.2 → 152.9 ms (+21 %); ⚠️ admin_usuarios 651.9 → 1449.3 ms (+122 %).
- **pc-02-holgura** frente a pc-01-base: ⚠️ login 16398.6 → 29310.2 ms (+79 %); ⚠️ mfa 5012.9 → 12605.2 ms (+151 %); ⚠️ token_codigo 411.5 → 16328.9 ms (+3868 %); ⚠️ token_refresco 9624 → 17764.7 ms (+85 %); ⚠️ introspeccion 11735.4 → 20457.3 ms (+74 %); ⚠️ userinfo 152.9 → 11582.9 ms (+7475 %); ⚠️ admin_usuarios 1449.3 → 18598.5 ms (+1183 %).
- **pc-03-cache1h** frente a pc-02-holgura: login 29310.2 → 15690.8 ms (-46 %); mfa 12605.2 → 5096.4 ms (-60 %); token_codigo 16328.9 → 302.2 ms (-98 %); token_refresco 17764.7 → 8996.6 ms (-49 %); introspeccion 20457.3 → 10859 ms (-47 %); userinfo 11582.9 → 84.1 ms (-99 %); admin_usuarios 18598.5 → 1790.2 ms (-90 %).
- **pc-04-cerrojos** frente a pc-03-cache1h: ⚠️ login 15690.8 → 30389.1 ms (+94 %); ⚠️ mfa 5096.4 → 18937.6 ms (+272 %); ⚠️ token_codigo 302.2 → 16001.1 ms (+5195 %); ⚠️ token_refresco 8996.6 → 15452.8 ms (+72 %); ⚠️ introspeccion 10859 → 21045.6 ms (+94 %); ⚠️ userinfo 84.1 → 15310.1 ms (+18105 %); ⚠️ admin_usuarios 1790.2 → 17567.9 ms (+881 %).
- **pc-05-hilos48** frente a pc-04-cerrojos: ⚠️ login 30389.1 → 58597.1 ms (+93 %); mfa 18937.6 → 2113.9 ms (-89 %); ⚠️ token_refresco 15452.8 → 49153.6 ms (+218 %); ⚠️ introspeccion 21045.6 → 59998.2 ms (+185 %); userinfo 15310.1 → 5397 ms (-65 %); ⚠️ admin_usuarios 17567.9 → 39995.6 ms (+128 %).
- **pc-06-heap75** frente a pc-05-hilos48: login 58597.1 → 28168 ms (-52 %); ⚠️ mfa 2113.9 → 18472.3 ms (+774 %); token_refresco 49153.6 → 15967.4 ms (-68 %); introspeccion 59998.2 → 20985.4 ms (-65 %); ⚠️ userinfo 5397 → 16418.2 ms (+204 %); admin_usuarios 39995.6 → 18412.6 ms (-54 %).
- **pc-07-4cpu** frente a pc-06-heap75: login 28168 → 14266.6 ms (-49 %); mfa 18472.3 → 3391.9 ms (-82 %); token_codigo 17101.1 → 601.4 ms (-96 %); token_refresco 15967.4 → 3848.3 ms (-76 %); introspeccion 20985.4 → 4254 ms (-80 %); userinfo 16418.2 → 393.7 ms (-98 %); admin_usuarios 18412.6 → 701.7 ms (-96 %).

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
- **pc-01-base**: base: pool 18 (min 2) + escrituras 2, cerrojos 9/5s, verificaciones 4, Tomcat 200/100; 2 CPU
- **pc-02-holgura**: pool 32 (min 2) + escrituras 4, cerrojos 20/10s, verificaciones 8; 2 CPU
- **pc-03-cache1h**: base + caché de secretos 1 h + pg_stat_statements; 2 CPU
- **pc-04-cerrojos**: caché 1 h + pool 26 (min 2) + escrituras 4 (30 en total), cerrojos 18/20s; 2 CPU
- **pc-05-hilos48**: caché 1 h + pool 26 (min 2) + escrituras 4, cerrojos 18/20s, Tomcat 48 hilos/cola 500, JFR; 2 CPU
- **pc-06-heap75**: caché 1 h + pool 26 (min 2) + escrituras 4, cerrojos 18/20s, heap 75 %; 2 CPU
- **pc-07-4cpu**: caché 1 h + pool 26 (min 2) + escrituras 4, cerrojos 18/20s, heap 75 %; 4 CPU
- **pc-08-2instancias**: 2 instancias x 2 CPU; caché 1 h + pool 26 (min 2) + escrituras 4, cerrojos 18/20s, heap 70 %
