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

Latencias en ms. CPU en % de un núcleo, sumando todas las instancias (200 % = los 2 núcleos de una instancia). «marketplace 2500 ×2»: perfil del marketplace con 2 500 personas simultáneas y 2 instancias.

## Notas

- **2026-11-25-humo-x1**: VPS, 1 instancia
- **2026-11-25-mkt80-x1**: VPS, 1 instancia
- **2026-11-25-mkt2500-x1**: VPS, 1 instancia
- **2026-11-25-humo-x2**: VPS, 2 instancias
- **2026-11-25-mkt2500-x2**: VPS, 2 instancias
- **2026-11-25-mkt2500-x3**: VPS, 3 instancias
