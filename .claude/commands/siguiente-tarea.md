---
description: Ejecuta de principio a fin la siguiente tarea desbloqueada de la hoja de ruta o de las entradas de otros proyectos
---
Lee `docs/plan/estado.md`, `docs/HOJA_DE_RUTA.md` (solo la fila/sección de la tarea) y `docs/plan/entradas/`. La tarea es: $ARGUMENTS (si está vacío, la de mayor prioridad desbloqueada; lo que bloquea a un consumidor activo y es de bajo riesgo sube).

Ejecútala completa según CLAUDE.md §7, §8 y §9 sin preguntarme salvo decisión irreversible o que solo yo pueda tomar:
1. Actualiza la rama con `main`, comprueba árbol limpio y marca la tarea «en curso» en `estado.md`.
2. Lee la guía funcional y los ADR que afecten (búsqueda por identificador). Si hay RFC/spec, relee la versión vigente.
3. Haz un análisis de amenazas breve (STRIDE) y anota en `decisiones-por-defecto.md` lo que decidas por defecto.
4. Implementa la unidad vertical: migración compatible → dominio → API → portal/páginas (ES y EN) → auditoría → pruebas clave, incluidas autorización, acceso cruzado entre aplicaciones y abuso.
   - **Si la tarea toca front/UX** (`apps/portal-admin`, páginas alojadas en `apps/auth-server/src/main/resources/static/`, plantillas o estilos): **antes de codificar** sigue el paso «Front/UX con modern-web-guidance» de `docs/guias/metodo-ia.md` (skill `modern-web-guidance`: `search` → `retrieve` de las guías del caso y aplicarlas; `legacy-scan` de los archivos tocados al terminar). Solo HTML/CSS/JS de cliente: en tareas solo de backend no se usa.
5. Compila y ejecuta solo las pruebas afectadas (y `npm run verify:fast` si toca varios componentes); corrige hasta verde. Lo no probado, a `deuda-pruebas.md`.
6. Si hubo front/UX, cita en el PR las guías aplicadas y los hallazgos de `legacy-scan` resueltos o anotados en `deuda-pruebas.md`.
7. Cierra: guía, catálogo, hoja/entrada, `CHANGELOG` (sección «sin publicar»), `estado.md`, revisión del diff (sin secretos ni ediciones temporales de `BffHttp.java`).
8. Agrupa con el resto de trabajo pendiente de la rama y abre **un PR** (o push directo si estoy en modo local y `main` lo permite). Respóndeme en ≤ 10 líneas.
