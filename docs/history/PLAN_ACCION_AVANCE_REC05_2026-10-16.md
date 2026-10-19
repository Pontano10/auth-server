# Avance REC-05: experiencia y aceptación de recuperación

Fecha: **16 de octubre de 2026**. Estado: **REC-05 completada; aceptación local verificada**.

La [guía de UX y aceptación](../RECOVERY_UX.md) concreta los contratos y la matriz de pruebas.
Continúa los contratos de REC-02/03/04, sin incorporar un grant OIDC nuevo ni debilitar MFA.

## Entrega

- Error de producto `reauthentication_required`, HTTP 403, separado de permisos y de errores
  OAuth. El portal conserva la reautenticación humana requerida por el servidor.
- Recuperación de contraseña con mensajes para CSRF, límites y fallo de transporte; no reenvía
  cambios automáticamente ni promete rollback cuando se pierde una respuesta. Borra secretos
  al enviar/salir/volver y descarta respuestas tardías tras abandonar la página.
- Errores anunciados y foco accesible, alternativa de respaldo abierta tras su rechazo, reloj
  no intrusivo, reto caducado deshabilitado y bloqueo de ambos envíos durante bloqueo MFA.
- Respaldos/tarjetas del portal con foco y borrado mediante Escape/salida; una segunda petición
  ocupada no duplica la operación. La aprobación requiere otra consulta tras un intento fallido
  o una salida, evitando reutilizar una revisión cuya operación pudo llegar a confirmarse.
- Prueba positiva adicional con servidor real, contexto anidado y marca personalizada en móvil.
  Corrige contenido superior inaccesible por centrado vertical de formularios largos, estilos
  que anulaban `hidden` y envoltura de nombres de marca largos.

## Validación

La [evidencia coordinada](../audit/identity-action-rec05-results-2026-10-16.json), los
[resultados oficiales locales](../audit/identity-action-rec05-official-2026-10-16.json), el
[contraste de fuentes](../audit/identity-action-rec05-changes-2026-10-16.json) y la
[prueba de contexto/marca](../audit/identity-action-rec05-custom-context-2026-10-16.json) identifican la aceptación.

| Control | Resultado |
| --- | --- |
| Controles coordinados | **28 aprobados**, informes completos |
| Java `clean verify` | **526 pruebas**, sin fallos, errores u omisiones |
| MariaDB, esquema canónico con `validate` | **297 pruebas**, sin fallos, errores u omisiones |
| Biblioteca / scripts / RP Python / portal unitario | **16 / 24 / 14 / 62 aprobadas** |
| Chromium, batería estándar | **95 aprobadas**: 29 backend, 36 portal simulado, 15 + 15 portal real |
| Contexto anidado y marca | **2 pruebas positivas adicionales** contra Spring real; la primera también en móvil. SMTP simulado |
| Interoperabilidad independiente | **70 escenarios**, OPAQUE y JWT |
| Basic/Config oficial local | **72 módulos**: 48 aprobados, 8 avisos, 8 revisiones y 8 omisiones; 0 fallos |
| JaCoCo | **96,486% líneas / 90,617% ramas**, umbrales 90/90 |
| SpotBugs/FindSecBugs | Completo: **283 avisos**, 0 P1, 88 P2 y 195 P3 |
| Dependencias y secretos | OSV Maven/PyPI, npm completo/runtime y Gitleaks de los tres proyectos aprobados |

Se incorpora una regresión Java de contrato y se amplía la comprobación HTTP de recencia;
se añaden seis unitarias del portal y ocho casos de navegador a la batería estándar.
Las pruebas de contexto repiten los dos flujos positivos bajo una configuración distinta;
no se presentan como nuevos casos de persistencia. Se conservan las exclusiones por modo
de navegador y los avisos/revisiones/omisiones de la suite oficial. No se rebajan umbrales
ni se añaden exclusiones de cobertura o análisis. El gate estático no acredita la resolución
de todos los avisos inventariados.

Los logs y XML de aceptación se archivan en `.tmp/rec05-delivery-2026-10-16/`. Se cotejan
**482 fuentes: 2 nuevas, 22 modificadas y ninguna eliminada**
frente a REC-04. `auth-rs-lib` permanece sin cambios de fuente.


La matriz reutiliza y repite las regresiones de caducidad, consumo único, identidad/dirección
cambiada, bloqueo, concurrencia, SMTP e identidades ajenas. No sustituye esos controles por
pruebas de presentación ni duplica los casos de persistencia para incrementar el recuento.

## Trazabilidad

`.tmp/rec05-red-browser.log` reproduce sobre los recursos compilados de REC-04 la falta de
mensaje accesible ante HTTP 503: el navegador terminaba en una respuesta técnica. La candidata
con contexto/marca nuevos reproduce además un encabezado con coordenada vertical negativa en
móvil; `.tmp/rec05-custom-layout-red.log` conserva el fallo. La aceptación mantiene las
aserciones y aplica la corrección a los estilos compartidos.

Los errores de transporte de las nuevas pruebas de UI se inyectan mediante Playwright. Los
flujos positivos de contexto usan HTTP contra el servidor Spring con base efímera y SMTP
simulado. La captura móvil se obtiene antes de introducir credenciales.

## Límites y siguiente incremento

No se afirma certificación OpenID ni de accesibilidad, aceptación SMTP real, staging, HA o
independencia personal de operadores. Esas condiciones conservan sus tareas. La recuperación
mantiene MFA y no acredita resistencia al phishing. El siguiente incremento es **MFA-01**:
selección de soporte WebAuthn y contrato de factores antes de enrolar passkeys.

El plan queda en **17 completadas, 1 en curso y 31 pendientes**. F3 queda completada localmente;
BAS-03 y G1 conservan la ejecución en la forja real. Siguiente incremento: **MFA-01**.
