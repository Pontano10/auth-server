# Uso eficiente de Claude (menos tokens, más avance)

Lo que más gasta no es lo que escribes, sino **el contexto que se arrastra en cada mensaje**: todo lo leído, ejecutado y respondido en la sesión se vuelve a procesar en cada turno. Adaptado de STARGOLD; complementa [metodo-ia.md](metodo-ia.md).

## Reglas

1. **Una tarea, una sesión.** Al terminar una tarea, sesión nueva (o `/clear`). El estado vive en `docs/plan/estado.md` y en los commits.
2. **Deja que `CLAUDE.md` y los comandos hagan el trabajo.** `/siguiente-tarea` (o su alias `/siguiente-slice`), `/atender-entrada <proyecto>` y `/estabilizar`. No pegues requisitos ni archivos en el chat.
3. **Un mensaje completo mejor que cinco correcciones.** Di qué quieres, dónde y cómo se comprueba («arregla X en `ruta`; está bien si pasa el test Y»).
4. **Rutas, no contenido.** «Mira `docs/HOJA_DE_RUTA.md` P2.15» en lugar de pegar el texto.
5. **Modelo y esfuerzo justos.** Esfuerzo `high` por defecto; `xhigh` o `max` solo para repetir algo que salió mal. Tareas de tokens, sesiones, MFA o migraciones: el modelo más capaz; documentación y retoques: uno más ligero.
6. **Sin resúmenes largos.** Las respuestas de cierre, ≤ 10 líneas; pregunta por puntos concretos.
7. **Corta pronto** si va por mal camino y reconduce en una frase.
8. **Desactiva conectores que no uses** (Drive, Slack, navegador…): cada uno ocupa contexto en todos los mensajes.
9. **Pausas largas, sesión nueva.** Tras horas inactiva la caché se pierde.
10. **No esperes la CI en bucle**: el evento del PR despierta la sesión.

## Mejor / peor

| Mejor | Peor |
|---|---|
| `/siguiente-tarea` en sesión nueva | Encadenar tareas en la misma sesión |
| «Corrige `FooTest` y ejecuta solo ese test» | «Mira por qué falla todo» |
| Pegar las 10 líneas de error relevantes | Volcar logs completos de Maven o npm |
| Pruebas afectadas en local, el resto en la CI | Suite completa tras cada cambio |
| Revisores solo en `/estabilizar` | Revisiones manuales a mitad de trabajo |
| Modo plan solo para decisiones grandes | Modo plan en cada cambio pequeño |

## Cuando se repite un error

1. Sesión nueva.
2. Una frase con el síntoma y la ruta del test que falla.
3. Si a la segunda no se resuelve, sube un nivel de modelo antes de subir el esfuerzo.
