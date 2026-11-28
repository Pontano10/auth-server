# Estado del proyecto

Punto de reanudación. La lista única de pendientes y su orden están en [HOJA_DE_RUTA.md](../HOJA_DE_RUTA.md); las evidencias fechadas se conservan en sus guías.

- **Actualizado:** 28-11-2026 — **Decisiones de Cons sobre DA-33** (perfil granular y tope de sesión del portal, DA-34) en la rama `claude/project-thread-77vy7d`, PR pendiente de CI. P2.25-B y el hito del 28-11 integrados en `main` `dbaedb0` (#232), sin desplegar. Versión `0.1.0-SNAPSHOT`, sin publicar.
- **Decisiones:** SAML fuera del alcance inicial; solo reconsiderarlo con necesidad concreta y autorización de Cons. MFA externo nunca aceptado. Roles de administración solo endurecen MFA.
- **Base integrada comprobada:** `origin/main` `5d79573` (#231), que incluye P2.25-A (#229), pool 20/9 cerrojos, P2.27 (#231) y la copia nocturna (#230). Desplegado en el VPS de pruebas el 28-11 21:02 UTC.
- **P2.25-B:** vista previa de cuentas afectadas (mismo cálculo que el inicio real, aplicado y deshecho en la transacción), 409 salvo `acceptAffected` ≥ N, rechazo siempre si te deja fuera del portal o a todos los superadministradores, combinaciones imposibles comprobadas en clientes hijos y por rol. Portal: aviso con la lista y «Guardar igualmente». DA-32; sin migración SQL ni cambios de claims.
- **Verificación local de P2.25-B:** Java 21 sin JDK 25: `AdminApiIntegrationTest`, `MfaScopePolicyServiceTest`, `MfaPolicyServiceTest`, `MfaPolicyImpactServiceTest`, `CumulativeMfaFlowTest`, `PasskeyFlowTest`, `EmailLoginTest` en verde; portal `mfa-*` (9 casos), `ng build`, catálogo y contratos correctos. Sin suite completa, PostgreSQL real ni navegador; ver [deuda](deuda-pruebas.md).
- **Hito del 28-11:** cuatro revisores y `modern-web-guidance`; 1 grave y los medios de P2.25-B corregidos, guías alineadas; evidencia en [SECURITY_PROGRAM.md](../security/SECURITY_PROGRAM.md), DA-33 y P2.28. Las dos decisiones de Cons (5a, 5b) están aplicadas en DA-34: correo y teléfono con su scope; sesión del portal con el menor de los dos tiempos, visible en «Mi perfil → Sesiones».
- **VPS de pruebas, última evidencia:** `5d79573` (#231) el 28-11; #232 y DA-34 no desplegados. [Registro](../OPERATIONS.md#registro-del-despliegue-del-27-11-2026).
- **P2.27 (#231, desplegado):** pendientes ayudante del SDK, e2e de navegador y DPoP en la API de cuenta. Guía [PERFIL_DESDE_LA_APLICACION.md](../PERFIL_DESDE_LA_APLICACION.md); DA-31.
- **Siguiente:** CI e integración de DA-34; después **P1.4-A** (ASVS efectivo) y P2.26 (transferencia MFA por ámbito/rol y métodos de inicio).
- **Matriz ASVS:** 345 controles; 229 por determinar, 18 exclusiones propuestas, 98 aplicables (lectura del CSV, no conformidad). Evidencias P1.4-B; presentación P2.5.
- **Consumidores:** [Residencia](entradas/residencia.md), importación/restauración en VPS con orden de Cons; [STARGOLD](entradas/stargold.md), carga repetida el 28-11 (2 500 con 3 instancias sin fallos; login lento por steal), falta medir con CPU dedicada; Gestión/ConsGest, aceptación del ciclo completo P1.6/P1.7.
- **Depende de Cons:** proveedor OIDC/directorio SCIM/registro dinámico concretos; activación/proveedor push o SMS; SDK independiente/publicación; infraestructura, presupuesto y órdenes de VPS. No reabrir DA-03, DA-05 ni PERF-01 como bloqueos.
- **28-11-2026, carga y pool:** pool 20 y 9 cerrojos integrado y desplegado; resultados en [dimensionamiento](../PRUEBAS_DE_CARGA.md#segundo-ensayo-28-11-2026-caché-de-p220-pool-20-y-9-cerrojos).
- **SUP-01:** excepción temporal de desarrollo hasta el 17-12-2026; revisar al vencer, sin renovación automática.
- **Riesgos:** CI de ~1 h, login del portal e2e inestable; comprobar COOP con Gestión antes de un despliegue que la afecte. No desplegar sin orden escrita de Cons.
