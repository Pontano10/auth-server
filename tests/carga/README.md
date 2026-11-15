# Pruebas de carga

Guion k6, generador de datos y registro de resultados de los ensayos de carga de auth-server.
Procedimiento completo en [docs/PRUEBAS_DE_CARGA.md](../../docs/PRUEBAS_DE_CARGA.md); resultados en
[historial/](historial/README.md).

```bash
node tests/carga/ejecutar.mjs --datos datos-k6.json --perfil humo --ensayo 2026-11-20-humo
node tests/carga/registrar.mjs tests/carga/resultados/2026-11-20-humo
```
