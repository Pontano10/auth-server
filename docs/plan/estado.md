# Estado del proyecto

Punto de reanudación. La lista única de pendientes y su orden están en [HOJA_DE_RUTA.md](../HOJA_DE_RUTA.md); las evidencias fechadas se conservan en sus guías.

- **Actualizado:** 28-11-2026 — P2.25-A implementado en `codex/mfa-evidencia-factores`, pendiente de CI e integración. Versión `0.1.0-SNAPSHOT`, sin publicar.
- **Decisiones:** SAML fuera del alcance inicial; solo reconsiderarlo con necesidad concreta y autorización de Cons. MFA externo nunca aceptado. Roles de administración solo endurecen MFA.
- **Base integrada comprobada:** `origin/main` `a4f9605`, [PR #227](https://github.com/construk/auth-server/pull/227) integrado: tiempos BFF por HTTP y transferencia de sesiones (DA-28), migración aditiva `2026-12-04_inactividad_bff_por_sesion.sql`.
- **P2.25-A:** una prueba por método, validada individualmente; clase de passkey preservada con llave + TOTP en ambos órdenes, también en SSO; el correo del inicio nunca cuenta ni se ofrece como otro factor. Las sesiones antiguas vuelven a pedir la prueba que falta. WebAuthn permite completar MFA tras correo o federación; la gestión conserva contraseña reciente. DA-30; sin migración SQL ni cambios de claims.
- **Verificación local de P2.25-A:** 188 casos afectados aprobados en 11 clases con Java 25 (184 en la tanda y 4 repetidos tras corregir los fixtures; ninguno omitido). Catálogo (59 controladores, 278 mappings, 33 capacidades) y contratos (166 endpoints, 4 respuestas de sesiones) correctos. Sin suite completa, PostgreSQL real, navegador, conformidad ni carga; límites en [deuda de pruebas](deuda-pruebas.md).
- **Documentación:** reconciliados MFA/correo/WebAuthn, catálogo, hoja de ruta y estado de integración de #227; la estimación ASVS efectiva sigue pendiente de implementación en P1.4-A.
- **VPS de pruebas, última evidencia:** servidor y portal `24ab62c` (#225); este chat no ha desplegado #227 ni P2.25-A. [Registro](../OPERATIONS.md#registro-del-despliegue-del-27-11-2026).
- **Siguiente:** cerrar CI/integración de P2.25-A; después **P2.25-B** (cuentas afectadas/ámbitos hijos), P1.4-A (ASVS efectivo) y P2.26 (transferencia MFA por ámbito/rol y métodos de inicio).
- **Matriz ASVS:** 345 controles; 229 por determinar, 18 exclusiones propuestas, 98 aplicables (lectura del CSV, no conformidad). Evidencias P1.4-B; presentación P2.5.
- **Consumidores:** [Residencia](entradas/residencia.md), importación/restauración en VPS con orden de Cons; [STARGOLD](entradas/stargold.md), repetir carga y dimensionar 2 500; Gestión/ConsGest, aceptación del ciclo completo P1.6/P1.7.
- **Depende de Cons:** proveedor OIDC/directorio SCIM/registro dinámico concretos; activación/proveedor push o SMS; SDK independiente/publicación; infraestructura, presupuesto y órdenes de VPS. No reabrir DA-03, DA-05 ni PERF-01 como bloqueos.
- **SUP-01:** excepción temporal de desarrollo hasta el 17-12-2026; revisar al vencer, sin renovación automática.
- **Riesgos:** CI de ~1 h, login del portal e2e inestable; comprobar COOP con Gestión antes de un despliegue que la afecte. No desplegar sin orden escrita de Cons.
