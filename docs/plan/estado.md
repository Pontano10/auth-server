# Estado del proyecto

Punto de reanudación. La lista única de pendientes y su orden están en [HOJA_DE_RUTA.md](../HOJA_DE_RUTA.md); las evidencias fechadas se conservan en sus guías.

- **Actualizado:** 01-12-2026 — `main` en `d31b8ab` (#242, AFORIA tanda 1), sin desplegar (el VPS sigue en `c6b8366`). P2.29 en la rama `claude/project-thread-hsexxh`, en PR. Versión `0.1.0-SNAPSHOT`, sin publicar.
- **AFORIA:** tanda 1 (#242, DA-44) con `config/apps/aforia.json`, registro abierto y cliente de máquina. Tanda 2 (DA-45, P2.29): invitación de máquina con `allowExisting` y «Aceptar el acceso» en la página de invitación; sin migración. Probado en local con Java 25: suite del servidor completa (1 567, H2) y prueba de la página. Sin PostgreSQL ni navegador (CI). **VPS (30-11, orden de Cons):** rol `PUBLICO`, cliente `aforia-maquina`, logo y registro abierto aplicados por SQL equivalente al documento, con copia previa en `~/copias/`. [Registro](entradas/aforia.md).
- **DA-41:** DPoP en `/provision/**` (P2.24) y `/account/v1/**` (P2.27); huella del conjunto exacto de cuentas afectadas en MFA e importación (P2.28, portal la envía); importación de clientes y grupos en orden de código y grupo sin roles/atributos sin 500; `App` por lote; panel ASVS de aplicación con el cliente más débil (DA-17 7b; 7c cerrado sin código); foco del selector de grupo. Sin migración.
- **Probado en local (Java 21, H2):** `MachineAdminApiTest`, `ProvisionBearerIsolationTest`, `DpopFlowTest`, `AccountApiTest`, `ConfigTransferApiTest` (33), `GroupsTest`, `MfaPolicyImpactServiceTest`, `MfaScopePolicyServiceTest`, `AdminApiIntegrationTest`; portal: specs de MFA, importación y ASVS, typecheck, lint y contrato. Sin PostgreSQL, navegador ni suite completa (lo hace la CI).
- **Decisiones:** SAML fuera del alcance inicial; MFA externo nunca aceptado; roles de administración solo endurecen MFA.
- **VPS de pruebas:** `c6b8366` (#234–#237) desde el 30-11, login en Gestión confirmado por Cons. #238 y DA-41 sin desplegar (sin migraciones). [Registro](../OPERATIONS.md#registro-del-despliegue-del-27-11-2026).
- **Marca de STARGOLD (30-11):** color `#172a45` e icono en `config/apps/marketplace.json`; ajuste de contraste del color de marca en el tema oscuro (`branding.js`). En el VPS hay que aplicarla en el portal (aplicación › Marca) o importando el documento.
- **DA-42 y DA-43 (#240):** ayudantes del SDK y parciales ASVS L3 con evidencia local; SAST regenerado sin diferidos.
- **Siguiente sin Cons:** e2e de navegador (selector de grupo, acción de cuenta con vuelta); matriz ASVS P1.4-B; revisión SAST P1.5; resto de P2.21/P2.28.
- **Matriz ASVS:** 345 controles; 229 por determinar, 18 exclusiones propuestas, 98 aplicables (lectura del CSV, no conformidad).
- **Consumidores:** [AFORIA](entradas/aforia.md), faltan P2.30 y P2.31 y desplegar P2.29; [Residencia](entradas/residencia.md), restauración de escaneados en VPS con orden de Cons; [STARGOLD](entradas/stargold.md), falta medir el login con CPU dedicada; Gestión/ConsGest, aceptación del ciclo completo P1.6/P1.7.
- **Depende de Cons:** proveedor OIDC/directorio SCIM/registro dinámico; push o SMS; SDK independiente y publicación; órdenes de VPS (despliegue, carga, recuperación); evaluación externa; 0.1.0.
- **SUP-01:** excepción temporal de desarrollo hasta el 17-12-2026; revisar al vencer, sin renovación automática.
- **Riesgos:** CI de ~1 h; login del portal e2e inestable. Un cliente de máquina con «Exigir DPoP» ya no puede usar `Bearer` en `/provision/**` (antes no debía tener el ajuste). No desplegar sin orden escrita de Cons.
