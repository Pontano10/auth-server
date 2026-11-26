---
description: Lee las necesidades que otro proyecto pide a Auth Server, las contrasta con el código y las planifica en la hoja de ruta
---
Proyecto origen: $ARGUMENTS (p. ej. `stargold`; fichero de origen en `docs/plan/entradas/README.md`).

Sigue CLAUDE.md §6:
1. Lee el fichero de origen del repo hermano **sin modificarlo** y el registro `docs/plan/entradas/<proyecto>.md` (créalo desde `_plantilla.md` si es nuevo).
2. Para cada necesidad, contrasta con el código y las guías: ¿existe, falta poco o es nueva? Anota la evidencia (rutas, guía, ADR) en la columna de contraste. Si la necesidad implica front/UX (portal o páginas de login), anótalo en la hoja para que `/siguiente-tarea` aplique `modern-web-guidance` (`docs/guias/metodo-ia.md`).
3. Colócala en `docs/HOJA_DE_RUTA.md` (enlazando P2.x/P3.x si solapa, sin duplicar) con prioridad y dependencias. Si choca con una decisión firme o con «apagado por defecto», propón la variante compatible y anótala en `decisiones-por-defecto.md`.
4. Propón el reparto en el menor número de PR (tandas) y un orden.
5. Si te lo pido o la necesidad es de prioridad alta y bajo riesgo, empieza a implementarla con `/siguiente-tarea`.
6. Respóndeme en ≤ 10 líneas: qué existe ya, qué es nuevo, orden propuesto y qué decisión necesitas de mí (si alguna).
