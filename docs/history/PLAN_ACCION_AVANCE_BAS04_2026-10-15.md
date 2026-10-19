# Avance BAS-04: perfil, políticas y límites

Fecha: **15 de octubre de 2026**. Estado: **BAS-04 completada; G1 abierta**.

El [ADR 0003](../adr/0003-perfil-oidc-politicas-y-limites.md) fija el perfil interno `construk-code-v1`, el catálogo de capacidades, los límites de personalización y las políticas que utilizarán las siguientes tareas. Las [evidencias de esta ejecución](../audit/identity-action-bas04-results-2026-10-15.json) sustituyen las cifras de pruebas del avance anterior para este código; las evidencias históricas se conservan.

## Cambios implementados

- Vida de JWT de acceso limitada al mínimo entre el TTL del cliente y un techo global: **300 s por defecto**, configurable entre 60 y 3.600 mediante `OIDC_JWT_ACCESS_TOKEN_MAX_LIFETIME_SECONDS`. Configuraciones fuera del rango impiden el arranque. Se conserva un TTL de cliente más corto.
- Code y refresh calculan una única expiración efectiva para firma, fila persistida, estado de concesión/familia y respuesta `expires_in`. OPAQUE conserva su TTL; ID token y fecha absoluta del refresh no cambian.
- Se conserva la herencia cliente → aplicación → global. Un formato global sin resolver y un TTL de cliente inválido fallan de forma cerrada.
- Se elimina la sobrescritura por orden de beans: dos extensiones no pueden emitir el mismo claim, incluido el namespace de roles integrado. Claims de protocolo, evidencia de autenticación y `email_verified` están protegidos; nombres vacíos/nulos y valores nulos abortan emisión. La composición se centraliza en `AccessTokenClaims`.
- `ProtocolPolicyTest` prueba expiraciones, cambio OPAQUE/JWT en renovación, límite absoluto del refresh, Discovery y revocación online frente a validación de firma offline. El runner MariaDB incorpora esa matriz al esquema canónico.

No cambia el esquema en este incremento. No se transforman ni invalidan automáticamente los JWT anteriores al configurar un techo nuevo. Las extensiones de código siguen siendo componentes de confianza; estas comprobaciones no son un sandbox.

## Decisiones que habilitan los siguientes incrementos

Se fija Code/query con PKCE S256, subject público y RS256 como objetivo inicial de interoperabilidad. El servidor soporta seis algoritmos probados, con una clave activa global; no existe negociación por cliente. OID-01/OID-03 deben concretar la configuración oficial y resolver sus desviaciones. El perfil interno no se presenta como certificación OpenID.

La administración del OP y UserInfo ya consultan el estado en cada petición. Para APIs externas privilegiadas se exige introspección sin caché positiva de bearer ni políticas. En consumo ordinario, un JWT local puede seguir aceptándose hasta `exp` más la tolerancia del consumidor: con techo 300 s y tolerancia objetivo máxima 60 s, la cota conservadora es **360 s**. El OP no puede imponer la tolerancia o invalidar una caché de otro proceso. SDK-01/02/03/04 deben implementar y verificar ese contrato en consumidores.

La política de operaciones sensibles exige autenticación con antigüedad máxima de 300 s y factor vinculado al sujeto/acción. **El step-up por acción sigue pendiente de MFA-03**. Se distinguen ámbito de usuario, administración de aplicación, superadministración y recuperación global; ser app admin no concede recuperación de la identidad global.

El ADR también fija qué revoca una concesión, una retirada de consentimiento, un logout normal, un cierre explícito de dispositivo y un cierre global. SES-03 debe completar las barreras de flujos pendientes y esos ámbitos. Una política documentada no se cuenta como implementación de estas tareas.

## Verificación ejecutada

Antes de editar se compararon los 373 archivos inventariados tras SES-02, sin diferencias. Se conservó una copia previa en `.tmp/bas04-before-2026-10-15/`. El primer intento dirigido detectó un error en la aserción del nuevo test sobre arrays de Discovery; la metadata de la respuesta era correcta. Se corrigió el matcher y pasaron los 21 tests dirigidos. Los logs de ambos intentos se conservan; no se usa el intento fallido como aceptación.

La siguiente tabla corresponde a una ejecución completa posterior, con código formateado y sin cambios de fuentes durante la verificación:

| Verificación | Resultado |
| --- | --- |
| Runner coordinado | 23 controles, todos aprobados |
| Java `clean verify` | 294 tests, 0 fallos/errores/omisiones |
| MariaDB aislada, esquema canónico y `ddl=validate` | 127 tests, 0 fallos/errores/omisiones |
| auth-rs-lib | 16 tests aprobados |
| Portal unitario | 37 tests aprobados |
| Recolector de evidencia | 5 tests aprobados |
| Cobertura Java | 94.848% líneas; 90.584% ramas; mínimos 90/90 intactos |
| Chromium servidor | 8 aprobados |
| Portal simulado | 31 aprobados, 4 omitidos por corresponder al servidor real |
| Portal con servidor real y H2 efímera | 12 aprobados, 23 omitidos por corresponder al simulador |
| Contrato portal/backend | 65 endpoints coincidentes |
| SpotBugs/FindSecBugs | Completo, 271 avisos; 0 de prioridad 1; gate aprobado |
| OSV y npm audit | Sin vulnerabilidades notificadas en los inventarios consultados |
| Secretos | Directorios de los tres proyectos sin hallazgos según la configuración declarada |

No se cambiaron fuentes de la biblioteca ni del portal. El análisis estático conserva avisos de otras prioridades; el resultado no equivale a ausencia de defectos o vulnerabilidades desconocidas.

Reproducción:

```powershell
.\scripts\verify_security.ps1 -MariaDb -Secrets -Frontend -Browser `
  -NodeDirectory 'C:/Dev/Proyectos/Release/auth-server/.tmp/node-runtime/node-v24.21.0-win-x64' `
  -PortalDirectory 'C:/Dev/Proyectos/Release/portal-admin'
python -m unittest discover -s scripts/tests
python scripts/collect_security_evidence.py --portal-test-log .tmp/bas04-verification.log --output-directory .tmp/bas04-evidence
```

Runtime comprobado: JDK 21.0.2, Node 24.21.0 y npm 11.19.0. La evidencia privada conserva log, resultados, hashes de los 376 archivos inventariados y copia de entrega en `.tmp/bas04-delivery-2026-10-15/`.

## Estado del plan

El [backlog](../plan/identity-action-backlog-2026-10-15.json) queda con **5 tareas completadas, 4 en curso y 40 pendientes**. Siguiente tarea: **SES-03**, revocación por ámbito y barreras entre revocar, reanudar autorización y emitir credenciales. G1 permanece abierta; BAS-03, SES-03/04/06 conservan sus criterios pendientes.

No se ejecutaron certificación oficial, CI remota, staging HTTPS, consumidor independiente ni varias instancias. No hubo despliegue, publicación, correo real ni cambios de bases ajenas a las suites.
