# Avance CLU-03: ensayo reproducible de dos nodos

Fecha: 22 de octubre de 2026. Estado: completado; PR #46 fusionado en main (merge commit f236695). Los objetivos aprobados fueron failover ≤30 s, revocación efectiva en la siguiente petición y ≤1 s, y recuperación ≤30 s tras restaurar PostgreSQL.

## Alcance implementado

El ensayo levanta una red y contenedores desechables para PostgreSQL, dos JVM de auth-server y un proxy Nginx sin privilegios. La imagen Java usa Temurin 25; PostgreSQL y Nginx están fijados a versiones y digests. Las instancias comparten PostgreSQL, el secreto HMAC, el anillo de claves de cifrado y los fixtures. Las credenciales son aleatorias y solo viven durante la ejecución. Se limitan CPU, memoria y procesos, y el trap de salida elimina recursos aunque falle una aserción.

Playwright comprueba el uso único concurrente de un código de autorización, sesiones OP compartidas, revocación desde otro nodo, logout, límites de cuenta compartidos, continuación MFA y consentimiento iniciados en un nodo y procesados en otro, sesión durante una partición y caída de proceso, selección del upstream superviviente, indisponibilidad observable al detener el único proxy, fallo cerrado y recuperación ante caída de PostgreSQL, y acceso durante una rotación gradual de KEK con solapamiento de claves. El flujo de recuperación intercambia el código y consulta userinfo para obligar a cada nodo a leer la clave privada persistida, firmar tokens y servir el estado compartido.

El orden de rotación es: instalar la siguiente clave como clave de lectura en los dos nodos manteniendo K1 activa; promover B a K2 con K1 anterior mientras A sigue disponible con ambas claves; promover A a K2 y comprobar ambas rutas. Esto conserva capacidad de lectura durante el cambio. La retirada de K1 queda fuera de esta prueba porque requiere confirmar antes que todos los datos cifrados ya se hayan reenvuelto.

## Verificación local

- Temurin `25.0.4.1+1 LTS`: `mvnw -B -ntp -Psecurity-audit clean verify spotbugs:spotbugs` pasó con 821 pruebas, 0 fallos, 0 errores y 5 omitidas.
- JaCoCo: 7.438/7.722 líneas (96,32 %) y 3.997/4.430 ramas (90,23 %); superado el gate del 90 % en ambos.
- La suite Browser local pasó 29/29. `bash -n` para los scripts de clúster, `node --check` para las pruebas añadidas y `git diff --check` pasaron.
- La topología Docker de dos nodos no se pudo ejecutar desde este PC porque no hay daemon Docker disponible; el workflow browser del PR la ejecutó correctamente en Linux CI, como muestran los resultados siguientes.
- La suite local de 41 pruebas de scripts tuvo 38 éxitos y 3 fallos al ejecutar archivos de release con finales CRLF desde WSL. La misma suite pasó en Linux CI.

## Verificación del PR y medidas de clúster

El workflow [39806866933](https://github.com/construk/auth-server/actions/runs/39806866933), sobre el commit 3b00c0c08c7d5bffe9cd684c859b9221c1b920a7, terminó correctamente. Pasaron los checks requeridos verify, browser, security, postgresql, image y e2e; Verify usó Temurin 25.0.4, ejecutó 821 pruebas (0 fallos, 0 errores y 5 omitidas) y superó los gates de cobertura de líneas y ramas del 90 %. Las pruebas de scripts también pasaron en Linux CI.

Después de actualizar la documentación, el workflow [39812301463](https://github.com/construk/auth-server/actions/runs/39812301463), sobre el head 87f8cacf0cf1c8efb7961b69eda8608382c80eaa, volvió a pasar todos los checks requeridos. El ensayo midió revocación cruzada en 59 ms, failover y recuperación de sesión en 3.547 ms y recuperación tras PostgreSQL en 4.055 ms.

Las medidas registradas por el ensayo fueron:

- **Revocación cruzada entre nodos**: 77 ms hasta que el otro nodo rechazó el token (objetivo ≤1.000 ms).
- **Pérdida de nodo y recuperación de sesión**: 3.463 ms (objetivo ≤30.000 ms).
- **Reinicio de PostgreSQL y recuperación de sesión**: 4.543 ms (objetivo ≤30.000 ms).

El estado de sesión se confirmó en ambos nodos, la rotación gradual de KEK mantuvo disponibles las rutas y detener el proxy dejó el endpoint de autenticación indisponible. Se corrigió además la persistencia del estado Playwright al rotar silenciosamente la cookie de sesión, la recuperación del nodo sin volver a sembrar la base y el orden del escenario de caída del proxy.

## Decisiones y pendientes

No se encontró una caché local ni distribuida en auth-server; su caída queda como no aplicable mientras no se incorpore esa dependencia. El ensayo no despliega ni habilita varias instancias en staging.

La latencia de autorización/token/userinfo se registra como observabilidad y no tiene un umbral de aceptación separado. Los tres objetivos aprobados se cumplieron en el ensayo; CLU-03 queda cerrado tras la fusión del PR #46. El ensayo no desplegó ni habilitó varias instancias en staging, que conserva una sola instancia.
