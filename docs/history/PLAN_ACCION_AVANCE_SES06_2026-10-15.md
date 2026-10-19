# Avance SES-06: revocación y ventanas del consumidor

Fecha: **15 de octubre de 2026**. Estado: **SES-06 completada; G1 abierta por BAS-03**.

Se contrasta el contrato de revocación con un consumidor HTTP en otro proceso y un validador independiente. El [ADR 0006](../adr/0006-aceptacion-consumidor-y-ventanas.md) fija el alcance; las [evidencias](../audit/identity-action-ses06-results-2026-10-15.json) proceden íntegramente de `.tmp/ses06-verified.log`.

## Entrega

- Resource server de prueba en Node, con `oauth4webapi` 3.8.8, metadata/JWKS e introspección por HTTP. Sin repositorios ni código compartido con el OP. Se verifica que consumidor, JVM y worker tienen procesos distintos.
- Once casos nuevos cubren OPAQUE/JWT, con/sin refresh, revocación selectiva, concesiones supervivientes, audience y roles de aplicación, tipo de token, firma, issuer, algoritmo y scopes. Se conservan las ocho regresiones de navegador anteriores y las matrices MariaDB de emisión/refresh frente a revocación.
- Validación local con tolerancias de 0/60 s, aceptación anterior al límite y rechazo en `exp + tolerancia`. Introspección sin caché deniega después del commit. La caché ordinaria de prueba tiene TTL 20 s y caduca también en `exp`; un fallo no prolonga entradas vencidas.
- Dos casos de reloj real prueban tokens de 3 s frente a una caché de 20 s. Los demás bordes temporales usan reloj controlado por IPC del consumidor; no se presentan como mediciones de propagación de un sistema desplegado.
- Portal real ejecutado en **OPAQUE y JWT**, comprobando el token recibido y conservando informes separados. Los recorridos incluyen rotación, cierre selectivo, por navegador y global, limpieza local y reentrada SSO.
- Runner ampliado a 25 controles; siete pruebas del recolector, exigencia del resumen del consumidor y de ambos informes del portal, limpieza del resumen anterior e inventario de scripts/E2E. Audit npm también para las dependencias E2E. Helpers OAuth compartidos y contexto SSO persistente para no agotar la protección de 20 logins/minuto.

## Resultado final

| Control | Resultado |
| --- | --- |
| Runner coordinado | 25 controles aprobados |
| Java clean verify | 340 pruebas, 0 fallos/errores/omisiones |
| MariaDB aislada, esquema canónico y validate | 165 pruebas, 0 fallos/errores/omisiones |
| Biblioteca | 16 pruebas aprobadas |
| Portal unitario | 43 pruebas aprobadas |
| Recolector | 7 pruebas aprobadas |
| JaCoCo | 95.157% líneas / 90.359% ramas; gates 90/90 sin nuevas exclusiones |
| Chromium backend y consumidor | 19 aprobadas, incluidas 11 del consumidor independiente |
| Portal simulado | 32 aprobadas / 6 omitidas del modo real |
| Portal real OPAQUE | 14 aprobadas / 24 omitidas del modo simulado |
| Portal real JWT | 14 aprobadas / 24 omitidas del modo simulado |
| Contratos | 68 rutas y 4 respuestas coincidentes |
| SpotBugs/FindSecBugs | 278 avisos, 0 P1; análisis completo y gate aprobado |
| Dependencias y secretos | Controles OSV/npm y escaneos de directorio aprobados |

La aceptación cubre **79 recorridos Chromium** en los cuatro modos. El resumen `target/e2e/consumer-observations.json` conserva nombres, resultados y PIDs, sin tokens. Los intentos de desarrollo se guardan en `.tmp/ses06-consumer-development*.log`; las correcciones fueron de helpers/contexto y aislamiento entre los modos del consumidor de prueba. No se relajaron rate limits, timeouts de aserción, retries ni controles del producto para aprobar.

## Trazabilidad y reproducción

Los 442 inputs de SES-04 coincidían al empezar. El inventario actual tiene 449 entradas y amplía también archivos CJS; se conserva en `.tmp/ses06-inputs.json`. Informes, hashes y resumen del consumidor se archivan en `.tmp/ses06-delivery-2026-10-15/`. Runtime verificado: Java 21.0.2, Node 24.21.0 y npm 11.19.0.

```powershell
.\scripts\verify_security.ps1 -MariaDb -Secrets -Frontend -Browser `
  -NodeDirectory 'C:/Dev/Proyectos/Release/auth-server/.tmp/node-runtime/node-v24.21.0-win-x64' `
  -PortalDirectory 'C:/Dev/Proyectos/Release/portal-admin'
python scripts/collect_security_evidence.py --portal-test-log .tmp/ses06-verified.log --output-directory .tmp/ses06-evidence
```

El [backlog](../plan/identity-action-backlog-2026-10-15.json) queda con **8 tareas completadas, 1 en curso y 40 pendientes**. Solo BAS-03 permanece pendiente para G1: debe ejecutarse el pipeline coordinado en la forja real. El siguiente incremento de implementación será **OID-01**, configuración de la suite oficial y requisitos del perfil.

La fixture es una herramienta de aceptación local, no la implementación productiva de los modos bearer/caché de auth-rs-lib. SDK-01/02/03/04 y el RP independiente OID-02 conservan sus criterios; tampoco se acepta con ella una caché de políticas/roles de la biblioteca. El JWT local conserva la ventana residual acordada; no se ha añadido invalidación push.

No se ejecutó CI remota, suite/certificación OIDC oficial, staging HTTPS público ni varias instancias. No hubo despliegue, publicación, correo real, cambios de bases no efímeras ni alteración del trabajo previo.
