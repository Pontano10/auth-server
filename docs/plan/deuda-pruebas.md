# Deuda de pruebas

Pruebas que se dejaron para el siguiente hito `/estabilizar` (CLAUDE.md §7). Una línea por entrada: área — qué falta — por qué se aplazó. Se vacía en cada hito; lo crítico no se aplaza.

Hito del 27-11-2026: añadidas pruebas de regresión de los hallazgos (device grant con DPoP, miembros no vinculados y roles ajenos en la API de máquina, metadatos JPEG entre escaneos, directivas CSP desconocidas, actor de token opaco en el registro de rechazos, confirmaciones del portal). Nuevas abajo: DPoP y PAR sin e2e de navegador.

Hito del 26-11-2026: cerradas las migraciones `2026-11-17/18/19` y `2026-11-26` en PostgreSQL real (job `postgresql` de la CI de #204 y #211) y la e2e del step-up para clientes (job `browser-mail`, CI de #206 en adelante); añadidas pruebas de regresión de los hallazgos del hito (rebaja de passkey por `acr_values`, carrera por correo en el alta, reintento que reabría una solicitud revocada, registro del acceso y CSRF nuevo tras el alta).

Hito del 17-11-2026: cerradas la sección `selfRegistration` de exportar/importar, el recorrido HTTP del step-up por riesgo sin MFA de política (`StepUpAcrTest.aRiskSignalAsksForTheMailedCodeAndTheFlowEndsWithACode`) y `OperationsEndpointsTest` ejecutada sola. Lo que sigue necesita navegador, PostgreSQL real o k6, y se valida en la CI del PR o en staging; nada es crítico.

- Portal — login e2e inestable bajo carga de CI — se relanza una vez y se documenta; pendiente buscar la causa.
- P2.13 (registro abierto) — sin e2e de navegador del recorrido completo (solicitud → correo → confirmación) ni prueba automática de accesibilidad de `register.html`; sin carga k6 de `/register/request`. La CI (`browser`) ejecuta las e2e existentes; el recorrido nuevo necesita una spec.
- P2.14 (pantalla del portal) — sin e2e de navegador de Aplicación → Seguridad → webhook; cubierto con pruebas de componente y de servicio.
- Webhook — sin prueba de HTTPS real al receptor (`postJson` con cliente simulado) ni de rotaciones concurrentes (el bloqueo de fila de la aplicación se añadió en el hito; sin prueba de concurrencia).
- Tanda 2 — falta medir con k6 el coste de `isBlocked` en `/authorize` (una consulta por petición).
- e2e `browser-fixture/consumer-revocation.spec.cjs` («opaque: revocación selectiva con refresh») — falló una vez en la CI del PR #207 (cambio sin código de servidor) con `503` en la introspección en línea en lugar de `200`; pasó al relanzarla. Sospecha: `ClientSecretVerificationGate` responde `503` cuando coinciden más de 4 verificaciones Argon2. Pendiente reproducir y decidir si la prueba debe reintentar tras `Retry-After` o si el umbral es bajo.
- P2.2 textos de marca por idioma — sin spec e2e del login en inglés con texto propio; `branding.js` se comprobó en local con Playwright (página mínima, respuesta de `/login/branding` simulada: `es` muestra el mensaje común y `en` el suyo). La migración `2026-11-26_branding_texts.sql` la ejecuta el job `postgresql` de la CI.
- P1.4 nivel ASVS por ámbito — sin e2e de navegador del panel en Aplicación y Cliente; cubierto con pruebas unitarias de `asvs-controls.ts` (reglas y resolución de ámbito) y de componente de `asvs-panel` (carga, respuesta atrasada, error). Pendiente de la revisión de seguridad: nivel de la aplicación como mínimo de sus clientes y recorte con topes en el global (DA-17, 7b/7c).
- Alta con entrada automática — sin prueba del camino de error (fallo de BD tras crear la cuenta ⇒ «creada» sin continuación); el código lo cubre con un `try`, falta un doble que falle en `loadUserByUsername`.
- `deploy/dev` — el `compose` completo no tiene job de CI; la siembra se comprobó en local con Node 24 (contraseña y secreto aleatorios).
- Login alojado — sin e2e de la marca en inglés tras la recarga por idioma por defecto (ahora se evita pintar dos veces) ni del enlace «Continuar a tu aplicación» tras el alta.
- P1.4 V16 registro de rechazos — sin prueba de navegador ni de CI que lea el log real del contenedor; `security_refusal` está cubierto con pruebas unitarias del filtro y una de integración (acceso cruzado contado en `SessionLifecycleTest`). La rotación del log del VPS se verá al desplegar.
- ASVS L3 (#219, #220) — sin e2e de navegador de DPoP (cliente real firmando pruebas) ni de PAR obligatorio con el login alojado; cubierto con pruebas de integración MockMvc. Sin e2e de la confirmación del portal al exigirlos.
- COOP `same-origin` — sin prueba con Gestión (ventanas emergentes); comprobar antes de desplegar.

- DA-28, perfiles de sesión — pendiente verificar la migración aditiva `2026-12-04_inactividad_bff_por_sesion.sql` en PostgreSQL real y el vencimiento del portal en navegador con tiempos del cliente. La integración cubre HTTP simulado, rechazo de respuestas inválidas, caducidad en memoria/JDBC sobre H2, payloads anteriores y transferencia transaccional; los casos PostgreSQL de `SharedStateJdbcTest` los ejecuta la CI. Sin pruebas de carga ni conformidad OIDC completas en esta tanda.

- P2.25-A, evidencia por factor — 188 casos locales aprobados en 11 clases (184 en la tanda y 4 repetidos tras corregir fixtures), de servicio, serialización y HTTP con MockMvc/H2; las assertions WebAuthn se firman con JCA, sin simular el verificador. Pendiente navegador con autenticador virtual y sesión JDBC sobre PostgreSQL real al actualizar de versión; sin suite completa, conformidad ni carga en esta tanda. No cambian los claims ni el esquema SQL.

- P2.25-B, cuentas afectadas — sin e2e de navegador del aviso (vista previa → «Guardar igualmente») ni prueba con PostgreSQL real del deshacer de la vista previa (H2 en `AdminApiIntegrationTest`); sin medir el coste con miles de cuentas (unas 9 consultas por cuenta relacionada). El caso «último superadministrador» solo con dobles (`MfaPolicyImpactServiceTest`): la integración no tiene cliente del portal.

Hito del 28-11-2026: añadidas pruebas de regresión de los hallazgos (exigencia personal de MFA en la medición, ruta antigua del cliente rechazada, cuenta propia fuera del alcance del portal, exigencia por rol que te deja fuera, aviso del portal con rol y cancelación). Sin prueba todavía: `invalid_username` de `/provision` (cubierto solo por las pruebas existentes de aprovisionamiento con nombres válidos) y los candidatos por aplicación de la medición con miles de cuentas.
