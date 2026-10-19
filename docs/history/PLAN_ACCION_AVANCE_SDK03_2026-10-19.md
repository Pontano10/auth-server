# Avance SDK-03: authorities y cachés sin ampliar permisos

Fecha: **19 de octubre de 2026**. Estado: **SDK-03 completada**.

## Entrega (auth-rs-lib #8)

- `AuthorityResolver`: cada scope pasa a `SCOPE_<scope>` y se aceptan roles `ROLE_<APP>_<rol>` leídos de
  `roles` (introspección) o `urn:construk:auth:authorization:v1` (JWT). Con `bearer.application` solo
  se aceptan los de esa aplicación; sin ella, nunca `ROLE_GLOBAL_*`. El claim libre `authorities` se ignora.
  Esto corrige que los JWT se quedaran sin roles en SDK-02.
- Caché opcional de introspección (`introspection-cache-ttl`, 0 por defecto, máx. 5 min). No supera
  `exp`, guarda resúmenes SHA-256 y tiene un número máximo de entradas. Los resultados inactivos y los
  fallos no se cachean. Ese TTL es el retraso máximo configurable de revocación o de cambio de roles.
- `policy-cache-ttl` está limitado a 1 h y el arranque falla si se supera. Una política vacía o
  expirada no conserva grants.
- Las cachés se pueden observar con `cacheSize()` y `snapshotTakenAt()`; la tabla de retrasos está en
  `docs/INTEGRATION_CONTRACT.md` de auth-rs-lib.

## Pendiente

- Medir los retrasos con un stack real en los consumidores de SDK-04.
