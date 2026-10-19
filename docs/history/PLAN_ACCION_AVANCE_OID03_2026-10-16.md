# Avance OID-03: correcciones y suite oficial local

Fecha: **16 de octubre de 2026**. Estado: **OID-03 completada; 28 controles finales aprobados**.

El [análisis OIDC actualizado](OIDC_ANALISIS_2026-10-16.md) compara requisitos, diferencias y ampliaciones. El [ADR 0009](../adr/0009-reuso-codigo-y-suite-oficial-local.md) fija la revocación por reuso y la frontera de la suite local. La [guía reproducible](../OIDC_CONFORMANCE.md) describe el runner, los ficheros privados y la interpretación de resultados.

Las [evidencias oficiales locales](../audit/identity-action-oid03-official-2026-10-16.json) conservan los 72 resultados y hashes. Las [evidencias coordinadas](../audit/identity-action-oid03-results-2026-10-16.json) recogen pruebas de producto, controles, inventario de fuentes y límites de la aceptación.

## Cambios

- Código consumido enlazado de forma única con su familia; el reuso con cliente, redirect y PKCE válidos revoca concesión, access tokens y refresh, incluidos descendientes rotados. El rechazo `invalid_grant` confirma la revocación mediante una excepción transaccional específica.
- Se recarga el código después del bloqueo del usuario para observar un canje concurrente y se bloquea la familia antes del código. Se conservan evidencia y revocación después de la expiración de canje, sin afectar a otras concesiones.
- Se centraliza la recarga y se controla el borrado concurrente del código mediante `invalid_grant`, con regresión reproducida antes de corregirlo. El helper devuelve su tipo OAuth concreto. La prueba de navegador exige revocación tras canje simultáneo y prueba el reuso de refresh con una concesión nueva.
- Esquema canónico actualizado para instalación nueva, sin migración legacy. Se preservan formatos cliente → aplicación → global, MFA, consentimiento, roles, digests, cifrado y personalización.
- Runner de la suite oficial por fuentes fijadas, JVM independiente, MongoDB por digest y loopback, OP con H2 efímera y correo simulado. Ejecución completa de Config y Basic con OPAQUE y JWT, capturas reales y cadencia que respeta rate limiting.
- Corregida la preparación de Config: el API recibe `{}` para las variantes ya fijadas por el propio plan. El navegador respeta POST y los parámetros originales. Los recolectores distinguen estado de ejecución y resultado; `SKIPPED` es un resultado de un módulo `FINISHED`.
- Gate `oidc-official` integrado en `verify_security.ps1 -Browser`. Los resultados parciales, duplicados, variantes incorrectas, procesos compartidos, fallos y revisiones sin capturas no se aceptan. Los originales sensibles quedan en `.tmp`; la proyección versionada contiene resultados y hashes.

## Resultado de la suite oficial

Revisión upstream: `bc8674283d8f78f5b8e7e5a9348eb4d44e1a49c9`, sin cambios en sus fuentes. El hash del JAR ejecutado queda en las evidencias. Se usa el comando documentado de construcción del tester sin sus tests unitarios; no se desactivan gates de auth-server.

| Formato | Config | Basic | PASSED | WARNING | REVIEW | SKIPPED | FAILED / INTERRUPTED |
| --- | --- | --- | --- | --- | --- | --- | --- |
| OPAQUE | 1 | 35 | 24 | 4 | 4 | 4 | 0 |
| JWT | 1 | 35 | 24 | 4 | 4 | 4 | 0 |
| Total | 2 | 70 | **48** | **8** | **8** | **8** | **0** |

Son 72 módulos evaluados; no se presentan como 72 aprobados sin matices. Los tres módulos que el upstream excluye por registro estático no se cuentan como ejecuciones: firma específica del ID token, ID token sin firma y request_uri sin firma. La firma se verifica en el flujo básico y en los consumidores independientes.

Por formato se conservan cuatro avisos: UserInfo con bearer en cuerpo no soportado; atributos opcionales de profile no almacenados; `acr` recomendado ausente ante `acr_values`; negociación opcional de `claims` esenciales no implementada. No se inventan datos ni niveles de garantía para eliminarlos.

Las cuatro revisiones visuales corresponden a `prompt=login`, `max_age=1`, redirect no registrado y redirect externo inválido con request object. Se guardan las pantallas reales antes de introducir credenciales o del rechazo local HTTP 400, y se conserva `REVIEW`. Las cuatro omisiones son address, phone, scope-all y request object sin firma, coherentes con las capacidades no anunciadas.

Las pruebas de reuso inmediato y tras 30 segundos pasan con ambos formatos y verifican la revocación del access token original.

## Verificación de producto

| Control | Resultado confirmado |
| --- | --- |
| Runner coordinado final | **28 controles aprobados**, sin sustituciones de estado |
| Java `clean verify` | **353 pruebas**, 0 fallos/errores/omisiones |
| MariaDB efímera, esquema canónico con `validate` | **177 pruebas**, 0 fallos/errores/omisiones |
| Nuevas regresiones de reuso | **6**, repetidas en H2 y MariaDB; una regresión unitaria adicional cubre las dos recargas ante borrado concurrente |
| Scripts/recolectores | **24 pruebas aprobadas** tras corregir el recolector e inventariar el esquema canónico |
| Biblioteca / portal unitario / RP Authlib | **16 / 43 / 9 pruebas aprobadas** |
| Interoperabilidad independiente | **31 + 31 escenarios aprobados**, OPAQUE/JWT |
| Chromium | **79 aprobadas**: 19 backend/consumidor, 32 portal simulado y 14 + 14 portal real OPAQUE/JWT |
| JaCoCo | **95,176% líneas / 90,417% ramas**, gates 90/90 sin nuevas exclusiones |
| SpotBugs/FindSecBugs | Análisis completo, **261 avisos: 0 P1, 85 P2, 176 P3**; gate aprobado, sin nuevas exclusiones |
| Dependencias y secretos | OSV Maven/PyPI, npm completo/runtime y Gitleaks aprobados |

Las regresiones nuevas cubren acceso sin refresh, descendientes rotados, código expirado, concurrencia, otra concesión del mismo cliente, cliente ajeno, secreto inválido, redirect incorrecto y PKCE erróneo. El flujo HTTP confirma `invalid_grant` y `Cache-Control: no-store` con revocación persistida.

## Trazabilidad y límites

La primera ejecución coordinada conserva dos controles fallidos: el recolector exigía equivocadamente un estado `SKIPPED` que la suite no tiene, y una prueba de navegador esperaba renovar la familia después de un canje simultáneo del mismo código. Los dos planes oficiales habían terminado sin fallos. Se corrigió el recolector contra el comportamiento upstream y la prueba contra el nuevo contrato de revocación. La revisión final añadió el control del borrado concurrente y volvió a ejecutar el runner completo. No se sustituyen resultados de módulos ni se convierte un error del lanzador en aprobado del OP.

El intento inicial queda en `.tmp/oid03-verified.log` y `.tmp/oid03-first-checks.json`. La ejecución final completa está en `.tmp/oid03-verified-final.log`, con `target/security/checks.json` aprobado y recolector `verification_passed=true`. No se utiliza un fichero de checks alternativo ni se modifica el resultado del intento anterior. El inventario final registra **426 entradas**, incluido `db/schema.sql`; las fuentes de auth-rs-lib y portal-admin coinciden con OID-02. Los avisos estáticos bajan de 278 a 261 al tipar los errores OAuth, sin suprimir hallazgos.

Los certificados efímeros no validan una cadena TLS pública. No se solicitó certificación, se desplegó staging, se probó HA, se enviaron correos reales ni se alteraron bases no efímeras. `REVIEW` sigue requiriendo revisión; OID-04 vuelve a ejecutar la aceptación tras los futuros BFF/SDK. **BAS-03 sigue en curso** por la forja real y **G1 continúa abierta**.

El [backlog](../plan/identity-action-backlog-2026-10-15.json) queda con **11 tareas completadas, 1 en curso y 37 pendientes**. El siguiente incremento de implementación es **SES-05**, outbox transaccional y Back-Channel Logout. Ese trabajo desbloquea las notificaciones y recuperación de F3.
