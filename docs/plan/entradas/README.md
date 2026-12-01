# Entradas de otros proyectos

Canal por el que los proyectos que consumen Auth Server le piden capacidades. Cada proyecto origen tiene aquí un fichero con una fila por necesidad; el original (p. ej. `../stargold/docs/plan/tareas-auth-server.md`) se lee **solo en lectura** y manda en el «qué» y el «hecho cuando».

## Cómo se atiende una entrada

1. Cons escribe, por ejemplo: «Implementa las tareas de `../stargold/docs/plan/tareas-auth-server.md` siguiendo el CLAUDE.md y la hoja de ruta de este repo» (o lanza `/atender-entrada stargold`).
2. La IA actualiza el fichero del proyecto (estado de cada fila) y **contrasta cada necesidad con el código y las guías**: ¿ya existe?, ¿falta poco?, ¿es nueva?
3. Lo nuevo se coloca en la hoja de ruta con su prioridad (enlazando P2.x/P3.x si solapa) y se implementa por tandas, agrupadas en pocos PR.
4. Cada necesidad se cierra con: PR, guía en `docs/`, prueba que cumple su «Hecho cuando» y actualización de la fila. Cons avisa al proyecto origen.

Estados: **Nueva** · **En análisis** · **Planificada** · **En curso** · **Entregada** · **Aplazada** · **Rechazada** (con motivo).

## Reglas

- Una necesidad ajena no anula una decisión firme (CLAUDE.md §3) ni el principio «capacidad apagada por defecto». Si choca, se propone una variante compatible y se anota en [decisiones-por-defecto.md](../decisiones-por-defecto.md).
- Nada de lo que se entregue puede estar hecho a medida de un solo consumidor: es una capacidad activable por aplicación.
- Las pruebas incluyen acceso cruzado entre aplicaciones.
- Plantilla para un proyecto nuevo: [_plantilla.md](_plantilla.md).

## Proyectos

| Proyecto | Fichero de origen | Registro aquí |
|---|---|---|
| STARGOLD (marketplace B2B) | `../stargold/docs/plan/tareas-auth-server.md` | [stargold.md](stargold.md) |
| Residencia Gestión (El Buifarán) | `../residencia-gestion/docs/plan/tareas-auth-server.md` | [residencia.md](residencia.md) |
| AFORIA (socios, entradas y acceso) | `../aforia/docs/plan/tareas-auth-server.md` | [aforia.md](aforia.md) |
