# Estado del proyecto

Punto de reanudación para cada sesión de IA. Máximo 20 líneas útiles; se actualiza al cerrar cada tanda de trabajo (CLAUDE.md §8.7). El trabajo pendiente vive en [la hoja de ruta](../HOJA_DE_RUTA.md); lo que piden otros proyectos, en [entradas/](entradas/).

- **Actualizado:** 25-11-2026 (relectura de las entradas de STARGOLD). Versión: `0.1.0-SNAPSHOT` (0.1.0 **sin publicar**, decisión de Cons).
- **Base:** `main` hasta el PR #204. Qué versión corre en el VPS de pruebas no se da por supuesto: **preguntar a Cons o comprobarlo antes de afirmarlo**.
- **Hito `/estabilizar` (17-11)** sobre la rama `claude/entrada-stargold-t3` (P2.14 portal, P2.13 y las correcciones del hito; cambios desde `dbf0cfb`). Cuatro revisores (seguridad, técnico, contratos, UX). Corregido: Bearer de persona aceptado en `/provision/**` (grave), correo con mayúsculas en el registro, reintento del aviso autobloqueado, outbox que mataba tipos desconocidos (vuelta atrás), eventos sin `scope`, lectura sin `appBlocked`, `register.html` con `Origin: null` (el formulario fallaba), concurrencia del webhook, purga en la retención, borrado con la cuenta, exportar/importar `selfRegistration`, accesibilidad. Detalle en CHANGELOG y DA-12.
- **Evidencia local (VPS, Docker JDK 25 / Node 24):** suite del servidor completa con cobertura y SpotBugs (ver `docs/security/SECURITY_PROGRAM.md`, sección del 17-11), portal (formato, tipos, lint, 205 pruebas, build, contratos, catálogo). **No local:** e2e de navegador, PostgreSQL real, conformidad/interoperabilidad OIDC, k6: van a la CI del PR (conformidad lanzada a mano).
- **SUP-01 (Cons, 17-11):** excepción temporal para GHSA-fc5q-39xc-vjpf (picomatch, solo desarrollo) hasta el **17-12-2026** en `config/security/advisory-exceptions.json`; al caducar, la auditoría vuelve a fallar.
- **Entradas de otros proyectos:** [entradas/stargold.md](entradas/stargold.md), revisadas el 25-11: AS-1…AS-5 y AS-7 en `main`. Quedan P2.19 (continuidad del alta, AS-1; DA-13), la siembra de AS-5 (P2.17) y AS-6 (P2.12).
- **Siguiente:** una tanda P2.19 + P2.17 + P2.18 (un PR); después P2.12 con el «sí» de Cons para el VPS. Despliegue de #202–#204 cuando Cons lo pida.
- **Pendiente de Cons** (detalle en la hoja): **DA-03**, DA-02, DA-04–DA-06, DA-12; P2.8, P2.11-C, P3.9; GOV-01/P3.8; SDK-01; CONS-02; proveedor externo real; 0.1.0.
- **Riesgos abiertos:** CI de ~1 h por PR; login del portal e2e inestable; migraciones `2026-11-17/18/19` sin probar aún en PostgreSQL real; cambios sin desplegar.
