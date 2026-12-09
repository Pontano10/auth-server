# Hoja de ruta de Auth Server

- Reconciliada: **30 de noviembre de 2026**. Base integrada: `main` `98c14c9` (#238). Desplegado en el VPS de pruebas: `c6b8366` (#234–#237); #238 sin desplegar. P1.4-A (#234) y P2.26 (#235) están integrados y se retiran de esta lista salvo lo indicado.
- Función: lista única de **trabajo pendiente**, prioridades y dependencias. Lo entregado se consulta en [Capacidades implementadas](CAPACIDADES_IMPLEMENTADAS.md), las guías y los registros de [entradas](plan/entradas/README.md).

## Rumbo y decisiones vigentes

- Configuración coherente **cliente > aplicación > global**, con herencia visible y topes por capacidad. Una sola contraseña por persona; fortaleza e historial globales. Los roles de administración solo endurecen el MFA (DA-25), no añaden otro nivel a toda la configuración.
- MFA propio: métodos aceptados, nivel mínimo y factores distintos. **El MFA de un proveedor externo nunca cuenta**, aunque declare `acr` o `amr`; `trusted_mfa` solo permanece por compatibilidad y se guarda como `false`.
- Federación inicial **solo OIDC**. SAML queda **fuera del alcance inicial por decisión de seguridad**: evitar su superficie y complejidad. Solo se reconsiderará si surge una necesidad concreta y Cons lo autoriza; no es una tarea pendiente de implementación.
- El portal calcula una **estimación** a partir de los ajustes y explica sus límites. Ni el perfil de sesión, ni el nivel interno de un factor, ni el número de factores acreditan por sí solos un nivel ASVS. La conformidad necesita evaluación y evidencia control por control.
- Riesgo: señales de intentos y automatización, solo step-up; sin bloqueo por riesgo ni GeoIP en el alcance actual. Push/SMS preparados, sin proveedor ni activación automática.
- Las capacidades avanzadas siguen previstas con sus dependencias; no desplazan la corrección del acceso, la configuración efectiva y la verificación de consumidores activos.
- `0.1.0-SNAPSHOT`, sin publicar hasta decisión expresa de Cons. Despliegues solo por orden escrita de Cons, también en el VPS de pruebas.

## Orden de continuación

| Orden | Unidad pendiente | Hecho cuando |
| --- | --- | --- |
| 1 | **Verificación y adopción** | Cerrar las pruebas aplazadas de los recorridos anteriores y P1.6 con consumidores; atender matriz P1.4, remates P2.21/P2.24 y medición P2.12 según sus dependencias. Las acciones en el VPS requieren orden de Cons. |

### Prioridad por importancia (Cons, 08-12-2026)

Orden entre proyectos (Cons, 08-12-2026, por importancia y **sin tener en cuenta los plazos**): 1) auth-server, 2) Residencia, 3) Gestión, 4) AFORIA, 5) STARGOLD, 6) SendMail y remote-fs. Criterio: valor para quien ya usa cada aplicación, riesgo para datos y dinero, y lo que desbloquea a otros proyectos. Lo que pida Cons en un hilo va por delante.

1. **Desplegar lo acumulado** con copia previa, cuando Cons escriba «Despliega». #259 a #265 corren en el VPS desde el 06-12 (`6fb8019`); el 08-12 a las 15:29 el VPS se vio al día. Sin desplegar con seguridad: #271 (ojo de la contraseña) y #272 (AR-8, migración `2026-12-10`). Comprobar el commit del VPS antes.
2. ~~P1.5~~ cerrada el 09-12-2026 (revisión manual completa, dos arreglos en el BFF).
3. **P1.8**: recuperación completa solo desde Drive en un servidor vacío, cronometrada (orden de Cons para el VPS).
4. ~~AF-10~~ entregada el 09-12-2026 (rol `CUMPLIMIENTO` en `config/apps/aforia.json`; falta crearlo en el VPS con orden de Cons).
5. **Remates** P2.21 y P2.28 (el 09-12 se hicieron la comprobación del `acr` en el BFF y `MachineAdminClient` con `allowExisting`, que cierra P2.29), P2.30 en el portal si se pide.
6. **P1.4-B** (matriz ASVS: clasificación completa el 09-12-2026, falta verificar los pendientes) y P1.3 (SDK con consumidor independiente, depende de Cons).
7. P2.4 a P2.12 según sus dependencias; P2.8 a P2.10 y P3 siguen parados hasta que haya un caso real.

Este orden dirige `/siguiente-slice` salvo petición concreta de Cons o bloqueo demostrado. Cada unidad puede agrupar cambios relacionados en un único PR. Las nuevas decisiones estructurales se documentan antes de implementar; los pendientes de proveedor no bloquean las tres primeras unidades.

## Estado de entrega y evidencia

- **Implementado en rama** no significa integrado; **integrado en main** no significa desplegado; **desplegado** no significa aceptado por el consumidor. Cada cierre identifica PR/commit y entorno de las pruebas.
- Los tiempos del BFF y la transferencia de sesiones están integrados en #227 (DA-28) y P2.25-A en #229. P2.25-B (DA-32) en #232, P1.4-A (DA-35) en #234, P2.26 (DA-36) en #235, remates DA-37/DA-39 y los hitos DA-38/DA-40 en #236–#238. La tanda DA-41 (DPoP en las API de máquina y de cuenta, huella de cuentas afectadas, nivel ASVS de aplicación) está integrada en #239; DA-42 (ayudantes del SDK) y DA-43 (parciales ASVS L3 y triage SAST) van en el PR siguiente. El registro del VPS sigue en [OPERATIONS.md](OPERATIONS.md#registro-del-despliegue-del-27-11-2026).
- La [deuda de pruebas](plan/deuda-pruebas.md) conserva lo que falta por ejecutar. Una suite parcial no acredita cobertura global ni sustituye PostgreSQL real, navegador, conformidad o carga.

## Necesidades de consumidores activos

- **STARGOLD:** AS-1…AS-5 y AS-7 tienen capacidad en main (#202–#206); quedan adopción y pruebas pendientes del [registro](plan/entradas/stargold.md), sin reabrir las capacidades entregadas. **AS-6 / P2.12:** repetido el 28-11 con la caché de P2.20, pool 20 y 9 cerrojos: 2 500 personas con 3 instancias sin fallos; falta la latencia del login, que requiere CPU dedicada.
- **Residencia:** AR-8 (borrado con rastro conservado, P2.32) hecha el 08-12 en [#272](https://github.com/construk/auth-server/pull/272), pendiente de CI, despliegue y adopción. AR-1 y AR-3…AR-6 integradas (#224; AR-1 anterior). Quedan importar `residencia.json`, entregar el secreto por canal seguro y restaurar una copia de escaneados en el VPS, por orden de Cons. AR-2 es una nota de diseño hasta que se solicite el cliente nativo. [Registro](plan/entradas/residencia.md).
- **AFORIA:** AF-1 y AF-3 entregadas con `config/apps/aforia.json` (sin código nuevo); AF-9 entregada (P2.23 y P2.29); AF-7 existía y AF-8 está respondida. AF-6 (P2.31) y AF-2 (P2.30) entregadas el 03-12 y desplegadas el 06-12; AF-4 y AF-5 dependen de Cons (P2.9, P2.6). Configuración aplicada en el VPS el 30-11 por orden de Cons; P2.29 desplegada el 06-12. AF-10 entregada el 09-12 (rol `CUMPLIMIENTO`, falta en el VPS). [Registro](plan/entradas/aforia.md).
- **Gestión/ConsGest:** AS-G1 entregada el 03-12 (límites del login sin Cloudflare Access, [registro](plan/entradas/gestion.md)). P1.6/P1.7 conservan la validación del consumidor y el ciclo de credenciales. Las pruebas del monorepo no sustituyen sus recorridos reales.

## Prioridades

- **P1:** confianza, evidencia y adopción antes de considerar uso estable o publicación.
- **P2:** capacidades y correcciones funcionales; el orden inmediato es el de la tabla anterior, no el número de fila.
- **P3:** expansión de mayor coste o riesgo, con necesidad y dependencias explícitas.

## P1 — Preparar un uso real y una primera publicación

### P1.3. SDK-01 — Validar el SDK con un consumidor independiente

**Qué debe hacerse:** integrar auth-rs-lib desde una aplicación consumidora separada del monorepo, comprobar compatibilidad y completar el flujo de versión candidata y publicación. Mantener el módulo Java 8 para los consumidores que lo necesiten.

**Pendiente:** demostrar compilación e integración con una aplicación consumidora independiente; documentar las combinaciones de Java y Spring realmente verificadas, separándolas de las previstas; cerrar el procedimiento de distribución y la autorización de publicación. La revisión de `consbonela-gestion` en `origin/master` (`99f8ef6`) no encontró una dependencia de `auth-rs-lib`: sus flujos OAuth existentes no constituyen evidencia de integración del SDK. El recurso de ejemplo del monorepo tampoco demuestra por sí solo adopción independiente. Las credenciales de Maven Central, si se usan, deben entregarse por un canal seguro y nunca guardarse en Git.

**Cierre:** consumidor independiente compila y ejecuta su integración contra la candidata; matriz de compatibilidad y procedimiento de publicación quedan documentados. Publicar requiere autorización de Cons.

### P1.4. SEC-01 — Alinear la estimación ASVS y completar la matriz

**P1.4-A, configuración efectiva:** integrado en #234 (DA-35): el panel lee la vista de MFA (métodos, nivel mínimo, factores; roles solo con persona en contexto), los métodos de inicio y las tres capas de sesión con el techo del servidor; añade 6.3.3 de nivel 3 (solo factores resistentes al phishing) y no mide a personas en clientes de máquina. DA-17 7b (nivel de la aplicación = su cliente más débil) en la tanda DA-41; 7c cerrado sin código (el servidor no guarda valores globales fuera de los topes).

Sin contexto de persona, el panel de un ámbito no puede suponer que todos sus usuarios tienen un rol o un factor configurado: debe explicar qué estima, qué excepciones no agrega y qué evidencia falta. Distinguir nivel de fiabilidad de método, perfil de sesión y estimación ASVS; el propietario no declara un nivel a mano.

**P1.4-B, evaluación de controles:** la matriz [asvs-controls.csv](security/asvs-controls.csv) contiene 345 controles: **297** aplicables y **48** exclusiones propuestas; ninguno queda por determinar (09-12-2026: los 212 restantes clasificados con su evidencia localizada en el código o la guía; 159 quedan `PENDIENTE_REVISION`, 112 `PARCIAL`, 68 con evidencia local y 6 `BRECHA`). Son clasificaciones, no controles verificados completos. La revisión fechada de los 92 controles L3 y el inventario V16 conservan sus resultados en [REVISION_ASVS_L3.md](security/REVISION_ASVS_L3.md) e [INVENTARIO_DE_REGISTROS.md](security/INVENTARIO_DE_REGISTROS.md).

**Pendiente:** los 16 mapeos de [asvs-ajustes.csv](security/asvs-ajustes.csv) ya siguen el modelo efectivo (P1.4-A) pero siguen `PROPUESTO_SIN_EVIDENCIA`; relacionar controles de tokens que no dependen de un ajuste; verificar los 159 controles `PENDIENTE_REVISION` (cada fila dice qué falta comprobar) y revisar las 48 exclusiones propuestas; desviaciones ya vistas: `base-uri self` en la CSP (el portal necesita `<base>`), cookie de sesión del servidor sin prefijo `__Host-`, HSTS sin `includeSubDomains` en Caddy (comprobar en el VPS) y sin lista común de destinos salientes; aportar evidencia reproducible y responsable/tratamiento de cada brecha. Priorizar los «Siguientes pasos sin Cons» de la revisión L3. Las decisiones de infraestructura de Cons permanecen en esa revisión y no bloquean lo independiente. P2.5 recoge la presentación de la matriz, sin duplicar el cálculo P1.4-A.

**Cierre:** cálculo coherente con lo que aplica el servidor, límites visibles y pruebas; cada control y exclusión revisado y cada afirmación con evidencia localizada. No declarar conformidad L2 ni L3 por la puntuación del portal.

### P1.5. SEC-02 — Triage de SAST y revisión de código sensible

**Qué debe hacerse:** revisar las áreas de emisión y validación de tokens, sesiones, recuperación de cuenta, BFF y MFA, y resolver contextualmente las observaciones SAST del [inventario de seguridad](security/static-findings.csv). El inventario tiene 662 filas (regenerado el 30-11-2026); ninguna queda como `REVISION_DIFERIDA`, no hay prioridad 1 ni errores de análisis.

**Hecho (09-12-2026):** inventario SpotBugs regenerado el 30-11-2026 (662 observaciones, ninguna diferida; DA-43) con dos fallos reales corregidos; revisión manual de recuperación de contraseña (03-12) y de tokens, sesiones, BFF y MFA (09-12) con dos arreglos en el BFF (cupo de sesiones por cuenta y recarga espaciada del JWKS) y riesgos residuales documentados ([evidencia](security/SECURITY_PROGRAM.md#revisión-manual-de-áreas-sensibles-p15-09-12-2026-evidencia-local-lectura-de-código-y-pruebas)). Queda solo mantener el triage del inventario cuando la CI lo regenere; no cerrar hallazgos solo por su antigüedad.

**Cierre:** todas las observaciones tienen una resolución trazable y la revisión de áreas sensibles deja hallazgos y riesgos residuales documentados.

### P1.6. CONS-01 — Validación de extremo a extremo con ConsGest

**Qué debe hacerse:** ejecutar con el consumidor real, en su entorno de pruebas, los flujos de login, MFA, logout, renovación, caducidad y revocación contra Auth Server. Registrar versiones, configuración sin secretos, casos y resultados.

**Pendiente:** completar y documentar las pruebas del consumidor desde Telegram, además de renovación, logout, caducidad y revocación. La suite local o de CI no sustituye la validación real, y no se deben registrar secretos. La evidencia anterior del entorno de pruebas está en [OIDC_CONFIGURATION.md](OIDC_CONFIGURATION.md): se registraron Auth y ConsGest saludables, el cliente/audiencia y las excepciones de ruta están configurados, y la introspección del token más las llamadas MCP `initialize`, `tools/list` y `mis_tareas_pendientes` pasan HTTP 200. Queda confirmar una nueva llamada del agente desde el DM permitido después de la corrección de autorización de audiencia y cubrir el ciclo de credenciales.

**Cierre:** ConsGest acepta el informe reproducible; el flujo OAuth completo de OpenClaw llega a ConsGest con los permisos acordados, ejecuta las acciones autorizadas y conserva evidencia de errores, logout y revocación.

### P1.7. CONS-02 — Sincronizar el despliegue de ConsGest y sanear credenciales

**Qué debe hacerse:** comprobar si siguen pendientes en el repositorio de ConsGest los cambios de despliegue acordados y la retirada del fichero de credenciales mencionado en el registro anterior.

**Pendiente:** verificar el estado actual en ese repositorio; trasladar la configuración al mecanismo aprobado de secretos; retirar el fichero del árbol activo solo después de preservar los secretos necesarios y rotar cualquier credencial que haya podido quedar expuesta. Si ya se completó, enlazar la evidencia y cerrar este punto.

**Cierre:** configuración sincronizada, credenciales fuera del repositorio y rotadas cuando corresponda; evidencia revisada con el propietario. No copiar ni mostrar secretos en esta hoja.

### P1.8. OPS-01 — Medir la recuperación completa y confirmar RTO/RPO

**Qué debe hacerse:** cronometrar una recuperación completa desde la declaración de indisponibilidad hasta que el servicio restaurado está healthy, incluyendo base de datos, secretos, configuración y comprobaciones funcionales. Comprobar que la copia recuperada satisface el RPO aprobado de 24 horas.

**Hecho (6 de noviembre de 2026):** ensayo aislado con restauración de las dos bases en 12 s y auth-server `UP` a los 29 s, con RPO de 0 h ([resultados](ENSAYOS_OPERATIVOS.md#resultados-de-los-ensayos-6-y-7-de-noviembre-de-2026)). La restauración desde Drive (7 de noviembre) también funcionó en 15 s. **Pendiente:** cronometrar una recuperación completa partiendo solo de Drive en un servidor vacío y medir con exposición por Cloudflare.

**Cierre:** la recuperación completa cumple el RTO de 30 minutos y RPO de 24 horas aprobados por Cons, o Cons registra objetivos revisados y acepta las medidas necesarias.

### P1.9. OPS-02 — Ensayar actualización, migración y rollback

**Qué debe hacerse:** actualizar entre versiones usando datos representativos y comprobar qué ocurre con migraciones, configuración, sesiones y revocaciones.

**Hecho (6 de noviembre de 2026):** bajada a #155 y vuelta a `main` con cortes de unos 25 s y 19 s, sesiones intactas y revocadas sin reaparecer; las migraciones recientes son aditivas y admiten rollback ([resultados](ENSAYOS_OPERATIVOS.md#resultados-de-los-ensayos-6-y-7-de-noviembre-de-2026)). **Pendiente:** ensayar con una migración no aditiva cuando exista.

**Cierre:** ensayo reproducible aceptado, con recuperación ensayada y sin pérdida de revocaciones.

### P1.10. RELEASE-01 — Decidir la primera versión 0.1.0

**Qué debe hacerse:** preparar la propuesta de versión cuando estén cerradas las tareas de preparación, seguridad y validación del consumidor.

**Pendiente:** si el repositorio pasa a ser público o admite colaboradores, habilitar antes el aviso privado de vulnerabilidades de GitHub y actualizar SECURITY.md (hoy el repositorio es privado y no necesita un canal externo). completar el checklist de release, presentar a Cons la evidencia y obtener una decisión explícita sobre la versión y su fecha. Preparar el proceso no autoriza a publicar.

**Cierre:** Cons aprueba expresamente la publicación y todos los gates acordados están en verde.

## P2 — Trabajo funcional pendiente

Los identificadores se conservan para trazabilidad; los números ausentes corresponden a capacidades ya entregadas. No se vuelven a listar como trabajo.

| Acción | Qué falta | Dependencia o criterio de cierre |
| --- | --- | --- |
| P2.4 — Auditoría externa | Transporte syslog y firma de lotes si se requieren; medir pérdida y duplicación con un colector real del envío HTTP existente. | Colector y transporte acordados; [guía](AUDITORIA_EXTERNA.md). |
| P2.5 — Vista de matriz ASVS | Presentar controles aplicables, brechas, fecha/versión de matriz y enlaces a evidencia. El panel actual estima desde ajustes; no equivale a esta vista de la matriz completa. | P1.4-B; cálculo efectivo en P1.4-A. |
| P2.6 — Adopción del inicio por correo | Decidir en qué consumidor se activa y verificar su recorrido. La capacidad ya existe; un ámbito puede activarla con el global apagado desde DA-26. | Elección del consumidor por Cons; [guía](EMAIL_LOGIN.md), [métodos](METODOS_DE_INICIO.md). |
| P2.7 — Device Authorization | Prueba de navegador del recorrido y de interoperabilidad con cliente de referencia. | Conservar límites y aprobación explícita de [DEVICE_AUTHORIZATION.md](DEVICE_AUTHORIZATION.md). |
| P2.8 — Registro dinámico | Concretar consumidor y aprobar diseño de alta y gestión, autenticación, cuotas, permisos, metadatos y auditoría. | Decidir RFC 7591 y si se necesita RFC 7592; [diseño](plan/REGISTRO_DINAMICO_Y_RIESGO.md). |
| P2.9 — Federación OIDC | Probar con un proveedor real vinculación explícita, vínculo por correo verificado, alta por dominio permitido, MFA propio y logout. | Elegir proveedor y entorno. SAML fuera del alcance inicial; MFA externo rechazado. [Guía](FEDERACION.md). |
| P2.10 — SCIM | Implementar recursos necesarios, autorización por aplicación, propiedad de atributos, conflictos, bajas, paginación y prueba con directorio real. | Directorio y alcance concretos; [diseño](plan/FEDERACION_Y_SCIM.md). |
| P2.11 — Riesgo | Medir señales de ráfagas y automatización ya implementadas, falsos positivos y recuperación; completar evidencia del step-up sin bloqueo. | Sin GeoIP ni señales geográficas. Una ampliación exige necesidad y decisión nuevas; [TOTP.md](TOTP.md#acceso-inusual-segundo-factor-por-riesgo). |
| P2.12 — Capacidad y varias instancias | Medido el 28-11 en el VPS con la caché de P2.20, pool 20 y 9 cerrojos: 80 personas sin fallos; 2 500 con 3 instancias, 0 % de fallos y todos los recorridos correctos, pero p95 de login de ~2 s por Argon2 de contraseñas y steal del 50-64 %. Falta: dimensionar 2 500 con CPU dedicada y validar caída de nodos, revocación, outbox y recuperación en el entorno acordado. La implementación P2.20 está entregada. Desde el 28-11-2026, por decisión de Cons, el pool por defecto es de 20 conexiones con 9 cerrojos ([OPERATIONS.md](OPERATIONS.md#capacidad-por-instancia-p220)). | Orden escrita de Cons para cada acción en VPS; [resultados y límites anteriores](PRUEBAS_DE_CARGA.md#dimensionamiento-para-el-marketplace). |
| P2.21 — Remates del hito del 26-11 | Completar step-up con passkey/tarjeta (la comprobación del `acr` devuelto en el BFF quedó hecha el 09-12-2026); revisar expulsión y métricas de caché; comprobación de audiencias reservadas anteriores; mejoras de marca por idioma, foco, contadores, CLS y ASVS en móvil. | Revalidar cada caso contra MFA unificado antes de implementar una solución basada en el método fijo anterior. |
| P2.23 — Cliente de administración por máquina en el SDK | `MachineAdminClient` hecho (DA-42, pendiente de PR). Falta: probarlo contra un servidor real en la e2e y, si se pide, firmar pruebas DPoP. | [ADMINISTRACION_POR_MAQUINAS.md](ADMINISTRACION_POR_MAQUINAS.md). |
| P2.24 — Remates del hito del 27-11 | Ajustes del correo como factor en el portal (desplegable de excepciones). DPoP en `/provision/**` hecho en la tanda DA-41; el resto en #238. | La prevención de dejar personas sin método la cubre P2.25-B (DA-32); replay compartido de DPoP en P3.2. |
| P2.28 — Remates del hito del 28-11 | Medición de P2.25-B: consultas por lote y sin recorrer todas las cuentas en cambios globales, cerrojo común entre cambios simultáneos (también en la importación de configuración, que desde P2.26 se mide entera). API de cuenta: sesiones solo de la aplicación o decisión documentada. Paso adicional tras entrar por correo sin otro factor: error accionable (STARGOLD pide `acr` de MFA). Tarjeta de coordenadas: `acr` frente a nivel 1. Portal: botones que pierden el foco al deshabilitarse, vocabulario («Heredar (no)», ASVS). Del hito del 29-11: medir también los métodos de inicio en vista e importación (hoy solo «queda al menos uno»); nombres de usuario con `@` en la lista de cuentas afectadas; lista de cuentas enfocable con teclado ya hecha, falta e2e del aviso. Del hito del 30-11 (DA-40): descripción para distinguir grupos con el mismo nombre (necesita un campo nuevo). Hechos en DA-41: conjunto exacto de cuentas (huella), foco y estilo del selector, aplicaciones por lote, orden de clientes y grupos al importar. | Decisiones de Cons en DA-33 (5a, 5b). |
| P2.29 — Invitar por máquina a un correo que ya tiene cuenta (AFORIA AF-9) | **Hecha.** Servidor, página y prueba de navegador (DA-45, 03-12); `MachineAdminClient.invite(email, role, allowExisting)` en el SDK (09-12). | [Guía](ADMINISTRACION_POR_MAQUINAS.md); [registro](plan/entradas/aforia.md). |
| P2.30 — Remates de la marca por entidad (AFORIA AF-2) | Hecho por máquina y en login/consentimiento (DA-49, 03-12). Falta: verla en el portal, en el cierre de sesión y en el correo del código, si AFORIA lo pide. | [Guía](MARCA_POR_APLICACION.md#marcas-de-entidad-p230). |
| P2.32 — Borrado con rastro conservado (Residencia AR-8, D-166) | Hecho en rama (DA-50): apartado por aplicación, retención por incidente, exportación con huella, `sid`, `origin` en `user.deleted` y modo petición. Falta: desplegar la migración `2026-12-10`; activarlo para `RESIDENCIA` con el plazo de Q-106 y marcar `users.trail`; que Residencia lo use (W-33 partes 3 y 4); llevar la política de borrado a la transferencia de configuración si se pide; probar en navegador «Bajas y rastro». | Decisión de Cons sobre el modo petición (DA-50 punto 7); [guía](PRIVACIDAD.md#borrado-con-rastro-conservado-ar-8). |
| P2.25-C — Preparación de factores por la persona | Asistente paso a paso en el perfil; hoy hay resumen y enlaces a las pantallas existentes. | Teclado, lector de pantalla, ES/EN y recorrido de recuperación. |
| P2.25-D — Push y SMS | Mantenerlos como no disponibles mientras no haya petición y proveedor aprobados; elegir e integrar proveedor solo cuando Cons lo decida. | MFA-01; no bloquea el resto del MFA. |
| P2.27 — Adopción de roles y perfil desde la aplicación | Catálogo de roles por máquina, eventos de roles, API de cuenta y acciones con vuelta están en la rama de este hilo (DA-31). Ayudante del SDK (`AccountApiClient`) hecho en DA-42. Falta: prueba de navegador acción → login → sección → «Volver a…». DPoP en `/account/v1/**` hecho en DA-41. | [PERFIL_DESDE_LA_APLICACION.md](PERFIL_DESDE_LA_APLICACION.md), [catálogo de roles](ADMINISTRACION_POR_MAQUINAS.md#catálogo-de-roles-p227); adopción por cada consumidor. |

## P3 — Capacidades avanzadas y de mayor riesgo

| Acción | Qué debe hacer y qué falta | Referencia para priorizar o diseñar |
| --- | --- | --- |
| P3.1 — Dispositivo de confianza que omite MFA | Diseñar credencial de dispositivo ligada a la cuenta, vencimiento, revocación, recuperación, aviso al usuario y efecto en L1–L3; proteger registro y uso con pruebas de robo/replay. No confundirlo con recordar una cuenta en el navegador. | Cons aprueba explícitamente la reducción de garantía y existe demanda. |
| P3.2 — DPoP pendiente | Nonces del servidor si se requieren; registro de pruebas de `/userinfo` compartido entre instancias; estrategia para el replay del SDK con varios nodos; comprobación de pruebas en el SDK Java 8, que hoy rechaza tokens ligados. | Consumidor y perfil de despliegue concretos; la API de máquina está en P2.24. |
| P3.3 — Aislamiento entre organizaciones | Diseñar aislamiento de cuentas entre organizaciones si se confirma un escenario multiempresa; grupos, roles heredados, multigrupo y aplicación propietaria ya existen. SCIM se sigue en P2.10. | Escenario aceptado; [decisión de aislamiento por aplicación](AISLAMIENTO_ENTRE_APLICACIONES.md). |
| P3.4 — Suplantación de usuario para soporte | Implementar acceso temporal con step-up, motivo, alcance mínimo, aviso visible al usuario, prohibición de acciones críticas si procede, auditoría inmutable y pruebas de abuso. | Hay necesidad de soporte que no se resuelva con herramientas menos privilegiadas. |
| P3.5 — Hooks o acciones personalizables | Elegir reglas declarativas o código ejecutable; fijar aislamiento, límites de tiempo/recursos, permisos, fallos, versionado y protección de claims y controles OIDC. Empezar con un caso acotado. | Hay varios consumidores con lógica realmente variable. |
| P3.6 — [OpenID Federation 1.1](https://openid.net/specs/openid-federation-1_1.html) | Diseñar entidades, trust anchors, resolución y publicación de metadatos, políticas y renovación/revocación de confianza, con interoperabilidad y respuesta ante compromiso. Es federación de confianza entre entidades, no login social. | Participantes concretos requieren una federación multi-organización. |
| P3.7 — [CAEP y Shared Signals Framework 1.0](https://openid.net/wg/sharedsignals/specifications/) | Definir emisor/receptor, eventos, autenticación, entrega, replay, correlación, semántica de revocación y privacidad; demostrar interoperabilidad con otro participante. No duplicar logout o revocación sin un perfil claro. | Un segundo sistema necesita intercambiar señales de sesión o riesgo en tiempo casi real. |
| P3.8 — Acciones de gobierno GitHub | Revisar si conviene mantener la exigencia de que la rama esté actualizada antes de integrar. Medir su coste y evaluar alternativas compatibles con protección de main; no debilitar la protección solo para acelerar CI. | Decisión explícita de Cons tras revisar el efecto en seguridad e integración. |
| P3.9 — Evaluación externa | Elegir pentest independiente, certificación oficial de OpenID, ambos o ninguno; definir alcance, proveedor, presupuesto y qué afirmaciones permitirá hacer cada resultado. La suite local no es certificación. | Decisión y presupuesto de Cons; puede ejecutarse antes de 0.1.0 si lo considera requisito. |

## Decisiones y acciones que dependen de Cons

- **SDK-01 / P1.3:** proyecto de integración independiente, distribución y eventual publicación del SDK; credenciales por canal seguro.
- **CONS-02 / P1.7:** verificar y sanear configuración/credenciales de ConsGest sin perder secretos necesarios; rotaciones solo con autorización.
- **OPS-01 / P1.8:** ordenar el ensayo completo desde Drive en servidor vacío; RTO 30 min / RPO 24 h ya acordados, solo revisar si la evidencia exige cambiarlos.
- **P2.6:** consumidor que activará inicio por correo. **P2.9:** proveedor OIDC real. **P2.10:** directorio SCIM concreto. **P2.8:** necesidad y alcance del registro dinámico.
- **MFA-01 / P2.25-D:** proveedor para push/SMS cuando se solicite su activación. Mantenerlos preparados e inactivos ya está decidido; no requiere una nueva confirmación para avanzar en los demás pendientes.
- **P2.12 / entradas de Residencia:** orden escrita para carga, importación de configuración y restauración de escaneados en el VPS.
- **P1.4:** las acciones de infraestructura/contrato enumeradas en [revisión L3](security/REVISION_ASVS_L3.md#lo-que-depende-de-cons), incluida la compatibilidad de COOP con Gestión antes de un despliegue que la afecte. GeoIP queda aplazado, no es una aprobación pendiente para el alcance actual.
- **GOV-01 / P3.8:** verificar protección y valorar la exigencia de rama actualizada; no modificar ajustes sin petición. **P3.9:** alcance, proveedor y presupuesto de evaluación externa.
- **RELEASE-01:** autorización expresa para publicar 0.1.0, todavía aplazada.
- **P2.32 / AR-8 punto 5:** si «Eliminar mi cuenta» en una cuenta de trabajo puede quedar como petición a la aplicación (modo `REQUEST`, apagado; DA-50), y los plazos de conservación que fije la gestoría o el asesor de protección de datos (Q-106 de Residencia).

**Decisiones ya tomadas, no bloqueos:** SAML fuera del alcance inicial; MFA externo nunca aceptado; roles MFA que solo endurecen (DA-25 sustituye DA-05); cliente propio con salvaguardas (DA-03); caché de secretos, opción a de PERF-01; global Equilibrado para sesiones (DA-27). Las decisiones por defecto no confirmadas se consultan en [su registro](plan/decisiones-por-defecto.md), sin presentarlas todas como preguntas que impiden avanzar.

**SUP-01:** cerrada el 03-12-2026: GHSA-fc5q-39xc-vjpf fue retirado el 18-11-2026 y la excepción se ha quitado de `config/security/advisory-exceptions.json`.

## Instrucciones para ejecutar esta hoja

- Al iniciar cada iteración, actualizar origin/main y comprobar que el árbol está limpio. Crear una rama de trabajo desde la base vigente y conservar cualquier cambio local ajeno a la tarea.
- Elegir la acción de prioridad más alta que esté desbloqueada. Si falta una decisión de Cons, avanzar en el análisis o trabajo independiente y no implementar la parte que depende de esa decisión.
- Implementar una unidad coherente en una rama separada. Incluir compatibilidad, migraciones, permisos, auditoría, recuperación y análisis de amenazas cuando apliquen.
- En cambios de código, compilar y ejecutar pruebas unitarias, integración, navegador y E2E según el alcance; antes de integrar deben pasar todos los checks obligatorios de main. Corregir cada fallo y repetir las pruebas afectadas. Para cambios exclusivamente documentales, validar enlaces y formato; no simular una compilación o despliegue que no cambie el producto.
- Cuando la tarea afecte al runtime, dejar preparado y documentado el despliegue. **Ejecutarlo solo por orden escrita de Cons**, también en el VPS de pruebas, después de los checks; comprobar salud y recorridos afectados y guardar evidencia del entorno concreto.
- Abrir una PR por unidad coherente con criterios de aceptación y resultados de prueba. Esperar los checks requeridos, corregir lo que falle y fusionar cuando las protecciones permitan la integración. Eliminar la rama solo si GitHub no lo hizo automáticamente.
- Antes de retirar un punto de esta hoja, integrar el cambio con evidencia y migrar la descripción de la capacidad terminada a su guía funcional y al [catálogo de capacidades implementadas](CAPACIDADES_IMPLEMENTADAS.md).
- Actualizar esta hoja al cerrar una tarea: retirar el punto terminado, reordenar lo que reste y registrar solo dependencias o decisiones aún abiertas. No incluir secretos ni datos personales en commits, PRs o evidencias.

## Evidencia y reglas de entrega

- Cada cierre debe enlazar PR, commit, informe, ejecución o prueba reproducible. No incluir secretos ni datos personales en la evidencia.
- Para cambios de código, exigir en el PR los checks de main: verify, browser, security, postgresql, image y e2e / e2e. Corregir los fallos antes de integrar; documentar explícitamente los checks omitidos y la causa.
- Las pruebas locales, CI, staging y producción son niveles de evidencia distintos. Un resultado de uno no se presenta como prueba de otro. La suite oficial de OpenID no certifica por sí sola el servidor.
- Despliegues, cambios de protección o configuración de GitHub, uso de credenciales de publicación y releases requieren decisión/autorización de Cons según corresponda.
- Conservar informes fechados, auditorías, ADR y logs como evidencia; la lista de trabajo pendiente se mantiene únicamente aquí.
