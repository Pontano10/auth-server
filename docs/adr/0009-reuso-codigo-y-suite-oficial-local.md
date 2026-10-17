# ADR 0009: reuso de código y suite oficial local

Fecha: 16 de octubre de 2026. Estado: aceptado para OID-03.

## Decisión

Un código consumido conserva una referencia única a su familia de credenciales. Un segundo canje válido para su cliente, redirect y PKCE devuelve `invalid_grant` y revoca esa familia, su concesión y todos sus tokens, incluidos los descendientes de refresh. Cumple la recomendación de [RFC 6749, sección 4.1.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2). Un consumidor JWT puramente local conserva la ventana de expiración ya definida.

El rechazo usa `AuthorizationCodeReuseException` y una regla transaccional específica que confirma la revocación. Los demás fallos continúan revirtiendo la transacción. No se utiliza una transacción autónoma que pueda adelantarse a la emisión o perder la barrera del usuario.

La secuencia es autenticación de cliente, búsqueda de propietario, bloqueo del usuario, recarga del código, bloqueo de familia y bloqueo del código. La recarga tras esperar al usuario permite observar la familia creada por un canje concurrente. Antes de revocar se verifican de nuevo cliente, redirect y prueba PKCE. Un intento con credenciales incorrectas o con un código de otro cliente no obtiene poder de revocación. La expiración de canje no elimina el valor del código como prueba de reuso.

La relación se añade al esquema canónico de instalación nueva. El futuro mantenimiento no podrá borrar códigos consumidos mientras sus familias sigan siendo utilizables; deberá eliminar códigos antes de borrar las familias referenciadas. Este incremento no introduce una limpieza que pierda esa evidencia.

Si el código desaparece durante una eliminación concurrente de cliente, su recarga devuelve `invalid_grant` en lugar de propagar `EntityNotFoundException`. La recarga y su traducción se centralizan; los errores transitorios de bloqueo mantienen el contrato existente de indisponibilidad temporal.

## Ejecución oficial

Se compila y ejecuta la revisión fijada de la suite OpenID Foundation sin modificar sus fuentes. Config OP fija discovery y registro estático: esos parámetros se omiten en su API para evitar la colisión que rechaza la suite. Basic OP los recibe como selección. El catálogo distingue variantes efectivas y variantes enviadas al API.

La suite corre en otra JVM, con MongoDB efímera en contenedor y bind de loopback. El OP usa H2 efímera y correo simulado. Chromium sigue las URLs y métodos pedidos, incluyendo POST con los parámetros originales. La cadencia respeta los límites del producto. No se desactivan autenticación, PKCE, CSRF, CSP ni rate limiting del servidor para obtener resultados favorables.

Las capturas se toman de la pantalla real pedida por el módulo, antes de introducir credenciales cuando es login. Subirlas a la suite local conserva `REVIEW`; no equivale a una revisión externa aprobada. Logs, configuraciones y capturas permanecen en `.tmp`. El recolector exporta identificadores, variantes, resultados, condiciones y hashes; exige ambos formatos y todos los módulos aplicables, sin duplicados ni errores del lanzador.

No se inventan claims ni se habilita bearer por cuerpo para eliminar avisos. No se añaden registro dinámico, tokens sin firma, request objects, scopes ni negociación de algoritmos sin implementación. Avisos opcionales y omisiones justificadas se conservan en el análisis.

## Límites

La ejecución local del software oficial aporta evidencia del perfil seleccionado. No constituye certificación OpenID, aceptación de un despliegue/proxy público, alta disponibilidad ni la revalidación final OID-04. Los certificados efímeros no verifican una cadena TLS pública. El modo dev de la suite, que inyecta su usuario de pruebas, está confinado al loopback. La compilación del tester sigue su comando documentado de construcción sin ejecutar sus pruebas unitarias; los gates del producto permanecen habilitados.
