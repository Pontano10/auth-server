# Hoja de ruta vigente

Fecha: **29 de octubre de 2026**. Sustituye a [PLAN_ACCION_ESTADO.md](PLAN_ACCION_ESTADO.md) como guía de «qué toca ahora». El [plan de acción del 15-10](PLAN_ACCION_IDENTIDAD_2026-10-15.md) y su [backlog](plan/identity-action-backlog-2026-10-15.json) pasan a ser el registro de lo ya entregado; el estado vivo conserva la evidencia técnica detallada.

## 1. Retrospectiva: qué se logró

El plan original tenía 56 tareas; **51 están completadas**. Lo importante, en claro:

- **El núcleo de identidad está construido**: sesiones y revocación coherentes, Back-Channel Logout, verificación de correo, recuperación de contraseña y de factores, passkeys, reautenticación para acciones privilegiadas, portal con BFF, SDK para APIs, `client_credentials`, `private_key_jwt`, PAR, pairwise, Resource Indicators, algoritmo y claims por cliente.
- **Calidad automatizada**: verificación en cada PR (tests, cobertura ≥90 % de líneas y ramas, SpotBugs, PostgreSQL, navegador, escaneo de secretos y vulnerabilidades, SBOM). La suite oficial de OpenID se ejecutó localmente el 29-10 en ambos formatos; conserva avisos, omisiones y casos que requieren revisión manual, y no equivale a certificación.
- **Operación probada en un entorno de pruebas**: métricas, alertas, rotación de claves, retención, copia externa y restauración (22 s en datos pequeños), carga válida, dos nodos en CI.
- **Un solo repositorio**: servidor, portal, SDK y pruebas e2e viven en el monorepo; `auth-e2e`, `portal-admin` y `auth-rs-lib` están obsoletos; ya no se publica en GHCR; el CI se divide en jobs paralelos.

### Qué se desvió o quedó sin cerrar

| Observación                                                                                                                                                                                                                                                                                          | Por qué importa                                                                                    |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| El plan se midió por **tareas hechas**, no por **producto utilizable**. 51/56 suena a casi terminado, pero las 5 restantes son dos acciones tuyas (GOV-01, REL-01) y tres ampliaciones sin consumidor (EXT-07/08/09).                                                                                | El plan dejó de decir qué falta para que el proyecto esté listo.                                   |
| El plan y el estado hablan de **cuatro repositorios**, `auth-e2e`, GHCR, runners Windows y MariaDB.                                                                                                                                                                                                  | Documentación desfasada que despista a quien la lea (incluidas futuras sesiones de Claude).        |
| Hay **dos backlogs paralelos**: el del plan de identidad y `monorepo-backlog.json` (MONO-00…11). Este último marca como «pendiente» trabajo que ya se hizo (CI unificado, docs) y otro que sigue siendo válido (catálogo de capacidades, portal completo, autoservicio).                             | Nadie sabe cuál es la fuente de verdad.                                                            |
| ~~Tres pantallas del portal mostraban **datos simulados** (actividad, historial de logins por usuario, entregas de back-channel)~~ Resuelto: las tres leen datos reales del servidor y el aviso «Datos simulados» se eliminó.                                                                        | —                                                                                                  |
| Aceptación de seguridad: ASVS con 333 controles «por determinar», 176 observaciones SAST con revisión diferida, revisión de código independiente aplazada, sin pentest, sin certificación OIDC. El margen de cobertura de ramas es de 0,07 puntos.                                                   | Es lo que separa «funciona» de «se puede confiar en producción».                                   |
| Una sola instancia en staging; el RTO nunca se cronometró de principio a fin.                                                                                                                                                                                                                        | La promesa de RTO ≤ 30 min no está medida de forma completa.                                       |
| Ningún consumidor real usa todavía el servidor como proveedor en serio. Las ampliaciones F9 se hicieron por estándar, no por necesidad.                                                                                                                                                              | Construir sin un usuario real arriesga acabar con funciones que nadie necesita.                    |
| ~~El test e2e de login del portal falla de forma intermitente.~~ Resuelto el 29-10: el BFF en Docker usaba el origen público para su backchannel; el presupuesto de login del test se perdía al reiniciar un worker de Playwright; y dos comprobaciones de sesión dependían de texto/URL inestables. | La causa quedó cubierta con configuración interna explícita y pruebas deterministas entre workers. |

**Conclusión**: la dirección era buena y el alcance técnico del plan está esencialmente entregado. Lo que falta no es «más funciones de identidad», sino **completar el producto visible, ganar confianza (seguridad y pruebas) y ponerlo a prueba con un consumidor real**. Las ampliaciones F9 restantes se aparcan.

## 2. Principios para lo que viene

1. **Un único backlog** (el de este documento) y una única fuente de estado. Los backlogs anteriores quedan como histórico.
2. **Producto antes que ampliaciones**: nada de DPoP, federación o SCIM sin un consumidor concreto que lo pida.
3. **Un consumidor real primero**: consgest (`gestion.construk.es`) es el primero, decidido el 26-10. Sigue en desarrollo y es entorno de pruebas, no producción; ya está conectado a `auth.construk.es`.
4. **Confianza medible**: cada fase termina con evidencia (CI, mediciones), no con «tarea marcada».
5. **Decisiones tuyas, no de Claude**: publicar 0.1.0, cambios en la configuración de GitHub, acciones en el servidor, objetivo ASVS.

## 3. Fases

### R0. Ordenar la casa (corto, sin riesgo)

| Id   | Trabajo                                                                                                                                                                 | Quién                             |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------- |
| R0-1 | Esta revisión: documentar la hoja de ruta, corregir el estado y marcar obsoleto lo que ya no aplica                                                                     | Claude (este PR)                  |
| R0-2 | [PR #76](https://github.com/construk/auth-server/pull/76) (SDK Java 8, se mantiene para clientes antiguos): llevarlo a verde y fusionarlo                               | Claude fusiona si está en verde   |
| R0-3 | Cerrar GOV-01: confirmar si «private vulnerability reporting» está disponible y activarlo                                                                               | Cons (ajuste en GitHub)           |
| R0-4 | Registrar que los requisitos de G1, G2 y G4 están completos y que G3 solo espera a REL-01 y GOV-01                                                                      | Claude (este PR)                  |
| R0-5 | Consolidar `docs/`: índice único ([docs/README.md](README.md)), índice del histórico ([history/README.md](history/README.md)) y README sin párrafos de «avance» (hecho) | Claude                            |
| R0-6 | Marcar `monorepo-backlog.json` como histórico y pasar lo vigente (MONO-06…09) a R1                                                                                      | Claude (este PR, nota en el JSON) |
| R0-8 | Script de despliegue de auth-server y portal desde el monorepo, separado del de gestión: `deploy/vps/desplegar-auth.sh` (hecho en el PR de despliegue)                  | Claude                            |
| R0-7 | **Hecho (29-10-2026):** estabilizar el test e2e intermitente del portal; causas corregidas y cubiertas con pruebas (evidencia abajo)                                    | Claude                            |

**Evidencia de R0-7.** El BFF usa un origen interno configurable para discovery, token y proxy de administración en Docker y mantiene el emisor público para el navegador. El presupuesto de login del E2E se persiste entre workers de Playwright; las pruebas de sesiones seleccionan el elemento por su ID de API y validan el parámetro `code` de la URL.

Validación local por gates: servidor 1.026 tests (0 fallos, 5 omitidos), SDK 48/48, portal 147/147 unitarios, UI mock 17 pasados y 7 omitidos, PostgreSQL 403/403, E2E real OPAQUE y JWT 25 pasados cada uno (9 omitidos por formato), SMTP 4/4, passkeys 4/4 por formato, clúster recuperado dentro del límite de 30 s e interoperabilidad OIDC 70/70. Seguridad: 40 pruebas de scripts, 0 coincidencias OSV y ningún secreto detectado. La suite oficial OIDC tuvo dos ejecuciones locales con avisos/omisiones/revisión manual, sin afirmar certificación.

### R1. Producto completo y usable

Antes llamado MONO-06…09. Objetivo: que un administrador y un usuario final puedan hacer **todo** lo que el servidor permite desde el portal, y que las pantallas con datos simulados pasen a datos reales.

| Id   | Trabajo                                                                                                                                                                                                                                                                                                                                 |
| ---- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| R1-1 | **Hecho (29-10-2026):** catálogo automático de mappings Spring, capacidades, rutas Angular, permisos, contratos y evidencias en [capabilities.json](capabilities.json); comprobación con `npm run verify:capabilities` y `npm run verify:contracts` (MONO-06)                                                                           |
| R1-2 | **Hecho (27-10):** Resumen, Notificaciones e historial de accesos muestran actividad, accesos por usuario y entregas de back-channel con datos reales (`/admin/superadmin/insights/activity`, `/users/{id}/logins`, `/logout-deliveries`); aviso «Datos simulados» eliminado (MONO-07)                                                  |
| R1-3 | **Hecho (29-10-2026):** rewrap desde Claves de firma con confirmación, step-up del servidor y resultado visible; visor de auditoría con errores y acceso superadmin comprobados (MONO-07). El outbox conserva la KEK anterior hasta vaciarse.                                                                                           |
| R1-4 | **Hecho (29-10-2026):** autoservicio completo en `/app/self`, incluida gestión de passkeys (alta, listado y retirada con WebAuthn, step-up y CSRF); perfiles, correo, factores, sesiones y consentimientos. Verificado con autenticador virtual y SMTP en E2E (MONO-08)                                                                 |
| R1-5 | SDK: consumidores independientes con versión candidata y publicada; decidir el destino del SDK Java 8 (MONO-09)                                                                                                                                                                                                                         |
| R1-6 | **Pedido el 27-10:** seguridad de sesión por niveles. Los ajustes global, aplicación y cliente con el nivel L1 a L3 ya están (parte 1) y `/authorize` los aplica (parte 2); falta decidir si los techos del servidor pasan a configuración. Guía en [SESSION_SECURITY.md](SESSION_SECURITY.md)                                          | Claude |
| R1-7 | **Hecho el 27-10:** historial de accesos por usuario y avisos de cierre de sesión con datos reales (`/admin/superadmin/insights/users/{id}/logins` y `/logout-deliveries`); pantalla «Sesión cerrada» y confirmación de cierre con el estilo del login; selector de cuentas recordadas en el login (hasta 5 nombres, nunca contraseñas) | Claude |
| R1-8 | **Hecho el 27-10:** revisión de la interfaz del portal (Apps en tabla con vistas aparte, clientes y usuarios de aplicación en vista propia, pestañas unificadas, Auditoría legible y filtrable, sesiones sin techos que contradigan el panel)                                                                                           | Claude |
| R1-9 | **Propuesto el 28-10 y empezado:** TOTP como segundo factor y rechazo de contraseñas filtradas ([TOTP.md](TOTP.md)). Hecho: avisos de acceso nuevo y exportar/importar configuración. Siguientes de la lista: atributos y claims personalizados                                                                                         | Claude |

**Evidencia de R1-1.** El verificador encontró 41 controladores y 177 mappings; relacionó 114 llamadas HTTP del portal con endpoints administrativos, clasificó 23 mappings sin pantalla directa en Portal Admin (API-only o parte de flujos alojados) y justificó 3 aliases. El rewrap detectado como hueco ya está conectado a Claves de firma con confirmación y step-up (R1-3). Los mappings de `/token` conservan sus restricciones `grant_type`; roles, guards, referencias DTO, pruebas y documentos también se comprueban. La gestión de passkeys está integrada en `/app/self`: alta/listado/retirada, autenticación WebAuthn para step-up y protección CSRF. El E2E de portal ejercita la operación contra el servidor real y los proyectos de navegador validan el ciclo de passkeys con OPAQUE y JWT; SMTP se comprueba por separado.

Cierra con: las pantallas antes simuladas alimentadas por datos reales (hecho), y cada capacidad del servidor alcanzable desde la UI o documentada como solo API.

### R2. Confianza y seguridad

| Id   | Trabajo                                                                                                                          |
| ---- | -------------------------------------------------------------------------------------------------------------------------------- |
| R2-1 | **Objetivo de seguridad decidido el 26-10: ASVS L2 primero**; L3 solo cuando L2 esté comprobado e implementado                   |
| R2-2 | Clasificar la matriz ASVS (aplica / no aplica / cumplido con evidencia) para el nivel elegido                                    |
| R2-3 | Revisión de código de las zonas sensibles (tokens, sesiones, recuperación, BFF) y triage de las 176 observaciones SAST diferidas |
| R2-4 | **Mejorado (29-10-2026):** cobertura de ramas en 91,168 %, 1,168 puntos sobre el umbral del 90 % (sube 0,405 puntos desde 90,763 %); pruebas de `AdminEndpointPolicyAudit` amplían la cobertura de caminos de la auditoría sin alterar producción. |
| R2-5 | Opcional y decisión de Cons: pentest independiente o certificación OIDC oficial                                                  |

### R3. Primer consumidor real y candidata a release

| Id   | Trabajo                                                                                                                                                    |
| ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| R3-1 | consgest ya está conectado: probar sus flujos reales (login, MFA, logout, caducidad, revocación) contra `auth.construk.es`; registrar lo que falle o falte |
| R3-2 | Cronometrar la recuperación completa hasta `healthy` y comprobar el objetivo RTO ≤ 30 min                                                                  |
| R3-3 | Ensayo de actualización: pasar de una versión a otra con datos, sin perder sesiones válidas ni resucitar revocadas                                         |
| R3-4 | Si R1–R3 salen bien, proponer a Cons la fecha de **0.1.0** (REL-01). Claude no publica releases                                                            |

### R4. Bajo demanda (aparcado)

EXT-07 (DPoP), EXT-08 (federación) y EXT-09 (SCIM) solo se activan cuando exista un consumidor que los necesite. La puesta en marcha de varias instancias (G4) se retoma si consgest o un segundo consumidor exige alta disponibilidad; el ensayo de CI ya existe.

## 4. Orden recomendado

`R0` ahora → `R1` y `R2-1/R2-2` en paralelo (la decisión del objetivo de seguridad es barata y desbloquea trabajo) → `R2-3/R2-4` → `R3` → release 0.1.0 si Cons lo decide. R4 se queda pendiente hasta que termine toda la hoja de ruta (decisión de Cons, 26-10).

## 5. Decisiones que necesitan a Cons

1. ~~#76 (SDK Java 8)~~: **decidido el 26-10**: se mantiene para clientes antiguos.
2. ~~Objetivo ASVS~~: **decidido el 26-10**: L2 primero, L3 después.
3. **GOV-01**: el repo es privado y debe seguir siéndolo. El aviso privado de fallos se activa en GitHub si está disponible para repos privados; `SECURITY.md` ya lo indica.
4. **0.1.0**: sigue aplazada; se revisa al terminar R3.

## 6. Reglas de trabajo (sin cambios)

Una tarea por PR, rama nueva desde `origin/main`, checks obligatorios en verde antes de fusionar, nada de releases publicadas por Claude, imágenes construidas en el host desde el tag (sin GHCR).
