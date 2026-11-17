# Hoja de ruta de Auth Server

- Estado: única lista vigente de trabajo pendiente y decisiones abiertas.
- Revisión: 17 de noviembre de 2026 (entrada de STARGOLD contrastada; resto, 13 de noviembre).
- Base comprobada para la iteración actual: `origin/main`, commit `bd06084` (PR #185).

Este documento contiene únicamente trabajo no terminado: producto, seguridad, operación, adopción y decisiones pendientes. Las capacidades ya entregadas están descritas en [Capacidades implementadas](CAPACIDADES_IMPLEMENTADAS.md) y en sus guías funcionales; no se mantienen aquí como tareas ni como inventario.

La hoja sintetiza los asuntos abiertos que constaban en PLAN_ACCION_IDENTIDAD_2026-10-15.md, PLAN_ACCION_ESTADO.md y el informe Propuestas Auth Server.html (28-10-2026), y añade las brechas relevantes de capacidades comparadas con otros proveedores. Esos documentos se citan como antecedentes, no determinan la estructura ni el estado actual. El HTML aporta propuestas: sus estados y sus instrucciones dirigidas a sus autores no son órdenes para este proyecto ni evidencia de implementación.

## Necesidades de otros proyectos

Lo que piden los consumidores (p. ej. STARGOLD) entra por [plan/entradas/](plan/entradas/README.md) y forma parte de este trabajo: cada necesidad se contrasta con el código y se ordena aquí con las demás, enlazando el punto P2.x/P3.x cuando solapa (AS-6 de STARGOLD es P2.12; AS-7, P3.3). No se duplican capacidades.

Entrada de STARGOLD, contrastada el 17-11-2026 ([registro y evidencia](plan/entradas/stargold.md)). Orden propuesto, un PR por tanda:

1. **P2.16 + P2.17 + nota de P3.3** (AS-4, AS-5, AS-7): prioridad alta en el origen y poco código.
2. **P2.15 + P2.14** (AS-3, AS-2): API y eventos para máquinas.
3. **P2.13** (AS-1): registro abierto, con propuesta de diseño previa.
4. **P2.12** (AS-6): varias instancias y carga con el perfil del marketplace.

## Cómo leer las prioridades

- **P1 — preparación y confianza:** trabajo de seguridad, operación y consumidor que se debe cerrar antes de considerar Auth Server listo para un uso estable o una primera publicación.
- **P2 — capacidades funcionales:** ampliaciones previstas, ordenadas por valor y dependencias.
- **P3 — expansión avanzada:** trabajo previsto de mayor coste o riesgo, que requiere diseño y verificaciones específicas.
- Todas las capacidades P2 y P3 forman parte del trabajo previsto. Sus condiciones orientan el diseño, las dependencias y la prioridad; no cancelan su implementación. Cada capacidad debe ofrecer activación y configuración en los niveles pertinentes, con precedencia y valores seguros documentados.

## Decisiones de producto del 4 de noviembre de 2026

- **Sesiones:** duración e inactividad configurables con precedencia cliente > aplicación > global; la implementación y sus pruebas están documentadas en [Seguridad de sesión](SESSION_SECURITY.md).
- **Seguridad:** los perfiles de seguridad deben ser configurables. Queda aclarar cómo se selecciona y evalúa el objetivo ASVS para cada perfil; la configuración por sí sola no acredita conformidad.
- **Capacidades P2/P3:** se desean todas, configurables y activables según las necesidades de cada instalación, aplicación y cliente cuando ese ámbito sea aplicable. Definir herencia, límites y valores seguros por capacidad.
- **Publicación:** la primera release se aplaza hasta que el propietario considere el proyecto suficientemente estable y avanzado.
- **ConsGest/MCP:** la activación está realizada según la evidencia disponible; siguen pendientes las pruebas reales y el ciclo de vida de credenciales.

## Decisiones de producto del 5 de noviembre de 2026

- **Límites (P2.3):** una sola contraseña por usuario. Fortaleza e historial son globales; intentos, bloqueo, caducidad y MFA obligatorio se resuelven cliente > aplicación > global y el global fija topes. Análisis en el proyecto, guía en [Límites por ámbito](LIMITES_POR_AMBITO.md).
- **Ensayos:** Cons autoriza ejecutar y documentar el ensayo cronometrado de recuperación (OPS-01), la revisión a fondo de ConsGest (CONS-01/02) y el ensayo de actualización y rollback (OPS-02), aunque cree que ya funcionan. Desde el 6 de noviembre de 2026 los ensayos sobre la VPS se lanzan desde la sesión remota del proyecto con confirmación escrita de Cons.
- **SDK-01:** se hará un **proyecto aparte de integración** con aplicaciones consumidoras (Java, y SDK adicionales en JavaScript, TypeScript, Python u otros) que ejecute todos los métodos de inicio de sesión: contraseña, MFA, passkeys, enlace, código en pantalla y cualquier variante futura. Véase [la propuesta](plan/SUITE_INTEGRACION.md).
- **GOV-01:** Cons cree que `main` ya está protegida; se verificará en GitHub y, si no, la protegerá él.

## P1 — Preparar un uso real y una primera publicación

### P1.3. SDK-01 — Validar el SDK con un consumidor independiente

**Qué debe hacerse:** integrar auth-rs-lib desde una aplicación consumidora separada del monorepo, comprobar compatibilidad y completar el flujo de versión candidata y publicación. Mantener el módulo Java 8 para los consumidores que lo necesiten.

**Pendiente:** demostrar compilación e integración con una aplicación consumidora independiente; documentar las combinaciones de Java y Spring realmente verificadas, separándolas de las previstas; cerrar el procedimiento de distribución y la autorización de publicación. La revisión de `consbonela-gestion` en `origin/master` (`99f8ef6`) no encontró una dependencia de `auth-rs-lib`: sus flujos OAuth existentes no constituyen evidencia de integración del SDK. El recurso de ejemplo del monorepo tampoco demuestra por sí solo adopción independiente. Las credenciales de Maven Central, si se usan, deben entregarse por un canal seguro y nunca guardarse en Git.

**Cierre:** consumidor independiente compila y ejecuta su integración contra la candidata; matriz de compatibilidad y procedimiento de publicación quedan documentados. Publicar requiere autorización de Cons.

### P1.4. SEC-01 — Calcular el nivel ASVS desde los ajustes y completar su matriz

**Qué debe hacerse:** el portal indica el nivel (L1, L2 o L3) que resulta de los ajustes de seguridad efectivos de cada aplicación y cliente; el propietario no lo declara a mano. Relacionar cada control ASVS con los ajustes que lo cumplen para que el nivel mostrado se derive de la configuración real y de la evidencia, sin afirmar conformidad. La matriz ASVS 5.0.0 tiene 345 controles: 333 con aplicabilidad POR_DETERMINAR y 12 con NO_APLICA_PROPUESTO. Clasificar la aplicabilidad y el estado de cada control con justificación.

**Pendiente:** la tabla control→ajuste ([asvs-ajustes.csv](security/asvs-ajustes.csv)) tiene de momento nueve controles (sesión V7.3.1 y V7.3.2, contraseña V6.2.1, V6.2.5, V6.2.9 y V6.2.10, intentos V6.3.1, MFA obligatorio V6.3.3 y límite de intentos de códigos de MFA V6.6.3) como propuesta sin evidencia, y el portal los evalúa en Seguridad › ASVS con los ajustes globales; falta ampliarla al resto de familias (MFA, tokens, auditoría), evaluarla también por aplicación y cliente y mostrar en el portal el nivel alcanzado y los controles que faltan para el siguiente. Revisar los 333 controles por determinar y las 12 exclusiones propuestas, aportar evidencia reproducible para cada control aplicable y asignar responsable/tratamiento a cada brecha. No declarar conformidad L2 ni L3 antes de verificarla.

**Cierre:** el nivel se calcula y se muestra desde los ajustes, está documentado de forma coherente; no quedan controles ni exclusiones sin revisar y cada afirmación de cumplimiento tiene evidencia localizada en el programa de seguridad.

### P1.5. SEC-02 — Triage de SAST y revisión de código sensible

**Qué debe hacerse:** revisar las áreas de emisión y validación de tokens, sesiones, recuperación de cuenta, BFF y MFA, y resolver contextualmente las observaciones SAST del [inventario de seguridad](security/static-findings.csv). El inventario tiene 405 filas tras corregir 22 avisos `throws RuntimeException` de `AuthorizationService`; ninguna queda como `REVISION_DIFERIDA`, no hay prioridad 1 ni errores de análisis.

**Pendiente:** las 71 observaciones que seguían diferidas recibieron una resolución en código (controles verificados, no falsos positivos genéricos). Falta confirmarlas regenerando el inventario con SpotBugs en CI (las clasificaciones se aplicaron a mano por tipo y clase), y completar la revisión de las áreas sensibles (emisión y validación de tokens, sesiones, recuperación, BFF y MFA), con hallazgos y riesgos residuales. Los retests incluyen la rotación del identificador de sesión al iniciar con passkey y las copias de parámetros OAuth; su evidencia y los demás controles revisados quedan en [SECURITY_PROGRAM.md](security/SECURITY_PROGRAM.md). No cerrar hallazgos solo por su antigüedad ni por estar fuera del umbral automático.

**Cierre:** todas las observaciones tienen una resolución trazable y la revisión de áreas sensibles deja hallazgos y riesgos residuales documentados.

### P1.6. CONS-01 — Validación de extremo a extremo con ConsGest

**Qué debe hacerse:** ejecutar con el consumidor real, en su entorno de pruebas, los flujos de login, MFA, logout, renovación, caducidad y revocación contra Auth Server. Registrar versiones, configuración sin secretos, casos y resultados.

**Pendiente:** completar y documentar las pruebas del consumidor desde Telegram, además de renovación, logout, caducidad y revocación. La suite local o de CI no sustituye la validación real, y no se deben registrar secretos. El estado actualizado de producción está en [OIDC_CONFIGURATION.md](OIDC_CONFIGURATION.md): Auth y ConsGest están saludables, el cliente/audiencia y las excepciones de ruta están configurados, y la introspección del token más las llamadas MCP `initialize`, `tools/list` y `mis_tareas_pendientes` pasan HTTP 200. Queda confirmar una nueva llamada del agente desde el DM permitido después de la corrección de autorización de audiencia y cubrir el ciclo de credenciales.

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

## P2 — Capacidades funcionales previstas

| Acción | Qué debe hacer y qué falta | Referencia para priorizar o diseñar |
| --- | --- | --- |
| P2.2 — Marca e idiomas por aplicación | Entregada la marca del login por aplicación (título, color, logo, mensaje; [guía](MARCA_POR_APLICACION.md)). La marca ya viaja en exportar/importar la configuración. El correo de código de inicio de sesión usa la marca de la aplicación de origen. Las pantallas alojadas tienen español e inglés (elección de la persona, idioma de la aplicación o idioma del navegador). Cada aplicación fija su idioma por defecto. Falta: textos de marca (título y mensaje) distintos por idioma. | Varias aplicaciones necesitan experiencia visual o textos propios. |
| P2.3 — Límites por aplicación y cliente | Entregados intentos, bloqueo, caducidad y MFA obligatorio por cliente y aplicación con topes globales ([guía](LIMITES_POR_AMBITO.md)). Entregados también el contador global de fallos por usuario entre aplicaciones, el nivel L1–L3 calculado en el portal y la comprobación de MFA al reutilizar una sesión SSO. El usuario ve el motivo cuando el bloqueo viene del contador global y el nivel L1–L3 tiene prueba de navegador. Los grupos tienen un recorrido de navegador (perfil `ui-mock`). | Aplicaciones con requisitos de acceso distintos y una sola contraseña. |
| P2.4 — Auditoría hacia un destino externo | Entregado el envío HTTP con cursor, reintentos y métricas ([guía](AUDITORIA_EXTERNA.md)). Alerta `AuthAuditForwardFailing` entregada. Falta: transporte syslog, firma de lotes y medir pérdida/duplicación con un colector real. | Existe requisito de respuesta a incidentes o centralización. |
| P2.5 — Panel ASVS | Mostrar estado, controles aplicables, brechas y enlaces a evidencia versionada; reflejar fecha y versión de la matriz y no afirmar certificación. | Depende de la matriz y de la evaluación de SEC-01. |
| P2.6 — Inicio sin contraseña por correo | Implementar código o enlace de un solo uso, con caducidad, consumo único, límites de abuso, protección frente a enumeración y política explícita de MFA y nivel de garantía. No tratarlo como equivalente a passkeys. Implementado con los valores propuestos (apagado por defecto, interruptor para superadministradores en el portal; [EMAIL_LOGIN.md](EMAIL_LOGIN.md)); diseño en [SIN_CONTRASENA_CORREO.md](plan/SIN_CONTRASENA_CORREO.md). Falta el interruptor por aplicación o cliente. | El consumidor tiene usuarios ocasionales y acepta el modelo de riesgo. |
| P2.7 — Device Authorization Grant, [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) | Añadir aprobación de inicio para CLI o dispositivo con entrada limitada, códigos de usuario, caducidad, polling limitado, aprobación explícita, protección contra phishing y pruebas de abuso/interoperabilidad. Entregado: `POST /device_authorization`, grant en `/token`, página `/device.html`, clientes públicos permitidos e IP aproximada en la aprobación ([guía](DEVICE_AUTHORIZATION.md)). Falta: e2e de navegador e interoperabilidad con un cliente de referencia. | Existe CLI, TV o dispositivo sin navegador o teclado adecuados. |
| P2.8 — Registro dinámico de clientes, [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591) y [RFC 7592](https://www.rfc-editor.org/rfc/rfc7592) | Diseñar registro y gestión por API, autenticación del software, límites, revisión de redirect URIs, permisos, rotación/revocación y auditoría. RFC 7592 es Experimental; acordar expresamente si se necesita. Diseño propuesto en [REGISTRO_DINAMICO_Y_RIESGO.md](plan/REGISTRO_DINAMICO_Y_RIESGO.md); espera decisión. | El alta manual deja de ser viable y hay clientes automatizados de confianza. |
| P2.9 — Federación de login OIDC/[SAML 2.0](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-tech-overview-2.0.html) | Conectar Auth Server como RP/SP con IdP externos OIDC y SAML; definir mapeo y vinculación de identidades, alta, MFA, logout, errores, aprovisionamiento y tratamiento de claims. Diseño propuesto en [FEDERACION_Y_SCIM.md](plan/FEDERACION_Y_SCIM.md). Parte OIDC implementada ([FEDERACION.md](FEDERACION.md)): vinculación por correo verificado y alta por dominio hechas; cierre de sesión desde el proveedor hecho; faltan SAML, aceptar `acr`/`amr` del proveedor como MFA y probarla con un proveedor real. | Probar interoperabilidad con proveedores concretos. |
| P2.10 — Aprovisionamiento [SCIM 2.0](https://www.rfc-editor.org/rfc/rfc7643) ([RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)) | Implementar los recursos y operaciones que requiera el directorio, con autorización, aislamiento, propiedad de atributos, conflictos, desactivación/borrado, paginación y pruebas de conformidad. Revisar perfil y erratas vigentes al iniciar. Diseño propuesto en [FEDERACION_Y_SCIM.md](plan/FEDERACION_Y_SCIM.md). | Un directorio consumidor exige altas, cambios o bajas automatizados. |
| P2.11 — Riesgo avanzado de acceso | Ampliar el step-up actual solo con señales justificadas: IP o país, automatización y patrones de acceso. Definir fuentes, privacidad, retención, umbrales, falsos positivos, explicación al usuario y recuperación ante bloqueo. Diseño propuesto en [REGISTRO_DINAMICO_Y_RIESGO.md](plan/REGISTRO_DINAMICO_Y_RIESGO.md). | El riesgo residual se demuestra con un consumidor y señales fiables. |
| P2.12 — Varias instancias en staging | Desplegar más de una instancia, validar estado compartido, balanceo, sesiones, revocación, outbox, actualizaciones y recuperación operacional. El clúster de CI no demuestra por sí solo este despliegue. Para STARGOLD (AS-6): medir además los perfiles de 80 y 2 500 inicios de sesión simultáneos con renovación de tokens y publicar el dimensionamiento por escalón en [PRUEBAS_DE_CARGA.md](PRUEBAS_DE_CARGA.md). | ConsGest exige alta disponibilidad o hay un segundo consumidor con ese requisito: STARGOLD lo es en su escalón E2. |
| P2.13 — Registro abierto por aplicación (STARGOLD AS-1) | Capacidad `self-registration` apagada por defecto y activable por aplicación: formulario de alta (correo, nombre, contraseña conforme a la política y a la comprobación de contraseñas filtradas), verificación de correo obligatoria y continuación del `authorize` original. Límites por IP y por correo, respuesta uniforme que no permita enumerar cuentas, punto de extensión para un desafío anti-bots y aceptación de términos con versión. Reutiliza invitaciones, verificación de correo y cubos de límites. **Antes de codificar:** propuesta de diseño y modelo de amenazas en `docs/plan/`. Pruebas de enumeración, de límites, de acceso cruzado y e2e del recorrido completo. Valores de partida en DA-06. | Alta en el origen; no bloquea su desarrollo (alta por invitación hasta el lanzamiento abierto). Tanda 3. |
| P2.14 — Eventos salientes de ciclo de vida de usuario (STARGOLD AS-2) | Webhook por aplicación, apagado por defecto, entregado desde la outbox existente con reintentos y entrega al menos una vez. Firma HMAC con secreto rotatorio, marca de tiempo y protección contra repetición; destinos sujetos a la misma política que Back-Channel Logout. Eventos mínimos: `user.blocked`, `user.unblocked`, `user.deleted` (anonimizado), `user.email_changed`, `user.email_verified`, con `sub`, tipo, instante e identificador único. Solo usuarios vinculados a la aplicación. Nombres y cuerpo pensados para poder mapearse a CAEP (P3.7) sin esperar a esa entrega. | Media. Tanda 2, junto a P2.15. |
| P2.15 — Administración para clientes de máquina (STARGOLD AS-3) | Ampliar la API de máquina existente (`/provision/apps/{appCode}/**`) con bloquear, desbloquear y revocar sesiones, autorizadas por token de `client_credentials` con scopes `users.read`, `users.block` y `users.sessions.revoke`, **solo sobre usuarios vinculados a la aplicación del cliente**. Auditoría con el `client_id` como actor. Mantener compatible el acceso actual por Basic. Prueba de acceso cruzado entre aplicaciones obligatoria. Definir qué significa «bloquear» para una máquina (bloqueo en la aplicación, no de la cuenta global) antes de codificar. | Media. Tanda 2. |
| P2.16 — Contrato de step-up para clientes (STARGOLD AS-4) | Hoy funcionan `max_age` y `prompt=login` y se emiten `auth_time` y `amr`, pero **no se emite `acr` ni se lee `acr_values`**. Hacer: emitir `acr` con valores documentados derivados de los factores realmente completados, aceptar `acr_values` para pedir un nivel (elevando con el factor que falte), anunciarlo en Discovery y permitir que una aplicación exija «contraseña + código por correo» en el step-up. Guía `docs/STEP_UP_PARA_CLIENTES.md` y e2e en la que un cliente exige reautenticación reciente y la obtiene con contraseña + código por correo. Cambio aditivo: quien no use `acr` no nota nada (DA-02). | Alta en el origen (bloquea S02 y S18). Tanda 1. |
| P2.17 — Aplicación consumidora lista para usar (STARGOLD AS-5) | (a) Marca de cliente *first-party* que omite la pantalla de consentimiento, apagada por defecto y reservada al superadministrador (DA-03, **pendiente de confirmar por Cons**). (b) Documento oficial exportable de la aplicación `marketplace` en `config/` y siembra de desarrollo con usuarios de prueba, más un `compose` de ejemplo que un consumidor pueda levantar. (c) Back-Channel Logout en desarrollo: sin excepción nueva; ejemplo documentado con HTTPS e IP autorizada en `oidc.backchannel.destinations` (DA-04). | Alta en el origen; su walking skeleton ya funciona con siembra propia. Tanda 1. |

## P3 — Capacidades avanzadas y de mayor riesgo

| Acción | Qué debe hacer y qué falta | Referencia para priorizar o diseñar |
| --- | --- | --- |
| P3.1 — Dispositivo de confianza que omite MFA | Diseñar credencial de dispositivo ligada a la cuenta, vencimiento, revocación, recuperación, aviso al usuario y efecto en L1–L3; proteger registro y uso con pruebas de robo/replay. No confundirlo con recordar una cuenta en el navegador. | Cons aprueba explícitamente la reducción de garantía y existe demanda. |
| P3.2 — [DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) | Vincular access tokens a una clave del cliente, validar pruebas DPoP, nonces y replay, y coordinar soporte con SDK y resource servers. Documentar interoperabilidad y estrategia de transición; emitir tokens solo si todo el trayecto los valida. | Un consumidor necesita reducir el riesgo de replay de tokens bearer. |
| P3.3 — Organizaciones, grupos y roles heredados | **Parcialmente hecho** (grupos, roles heredados, atributos de grupo y grupo activo por scope `group:<slug>`; ver [GRUPOS.md](GRUPOS.md)). Sigue sin existir aislamiento de cuentas entre organizaciones ni SCIM. Para STARGOLD (AS-7): nota de decisión `docs/AISLAMIENTO_ENTRE_APLICACIONES.md` sobre qué comparte un usuario entre aplicaciones de la misma instalación y recomendación entre instalación compartida o propia (tanda 1). | Existe un escenario multiempresa real aceptado para el aislamiento de cuentas. |
| P3.4 — Suplantación de usuario para soporte | Implementar acceso temporal con step-up, motivo, alcance mínimo, aviso visible al usuario, prohibición de acciones críticas si procede, auditoría inmutable y pruebas de abuso. | Hay necesidad de soporte que no se resuelva con herramientas menos privilegiadas. |
| P3.5 — Hooks o acciones personalizables | Elegir reglas declarativas o código ejecutable; fijar aislamiento, límites de tiempo/recursos, permisos, fallos, versionado y protección de claims y controles OIDC. Empezar con un caso acotado. | Hay varios consumidores con lógica realmente variable. |
| P3.6 — [OpenID Federation 1.1](https://openid.net/specs/openid-federation-1_1.html) | Diseñar entidades, trust anchors, resolución y publicación de metadatos, políticas y renovación/revocación de confianza, con interoperabilidad y respuesta ante compromiso. Es federación de confianza entre entidades, no login social. | Participantes concretos requieren una federación multi-organización. |
| P3.7 — [CAEP y Shared Signals Framework 1.0](https://openid.net/wg/sharedsignals/specifications/) | Definir emisor/receptor, eventos, autenticación, entrega, replay, correlación, semántica de revocación y privacidad; demostrar interoperabilidad con otro participante. No duplicar logout o revocación sin un perfil claro. | Un segundo sistema necesita intercambiar señales de sesión o riesgo en tiempo casi real. |
| P3.8 — Acciones de gobierno GitHub | Revisar si conviene mantener la exigencia de que la rama esté actualizada antes de integrar. Medir su coste y evaluar alternativas compatibles con protección de main; no debilitar la protección solo para acelerar CI. | Decisión explícita de Cons tras revisar el efecto en seguridad e integración. |
| P3.9 — Evaluación externa | Elegir pentest independiente, certificación oficial de OpenID, ambos o ninguno; definir alcance, proveedor, presupuesto y qué afirmaciones permitirá hacer cada resultado. La suite local no es certificación. | Decisión y presupuesto de Cons; puede ejecutarse antes de 0.1.0 si lo considera requisito. |

## Decisiones que debe tomar Cons

3. **SDK-01:** autorizar el proceso de candidato/publicación, elegir repositorio y artefactos de distribución y proporcionar las credenciales por un mecanismo seguro.
5. **OPS-01:** mantener el RTO de 30 minutos/RPO de 24 horas o aprobar objetivos revisados si el ensayo demuestra que no son alcanzables.
7. **CONS-02:** confirmar si el cambio del repositorio de ConsGest y la retirada/saneamiento del fichero de credenciales siguen pendientes; validar antes que no se pierdan secretos necesarios.
8. **P3.8:** mantener o cambiar la regla de rama actualizada antes de integrar. Recomendación inicial: mantenerla hasta que un análisis demuestre que otra opción conserva la protección.
9. **P3.9:** elegir evaluación independiente y aprobar presupuesto y alcance.
10. **RELEASE-01:** publicación aplazada hasta que el propietario considere el proyecto suficientemente estable y avanzado.
11. **P2/P3:** concretar para cada capacidad su prioridad, alcance, niveles configurables y criterios de aceptación.
12. **P2.17 (DA-03):** confirmar que un cliente propio marcado por el superadministrador puede omitir la pantalla de consentimiento. Recomendación: sí, con las salvaguardas de DA-03.

## Instrucciones para ejecutar esta hoja

- Al iniciar cada iteración, actualizar origin/main y comprobar que el árbol está limpio. Crear una rama de trabajo desde la base vigente y conservar cualquier cambio local ajeno a la tarea.
- Elegir la acción de prioridad más alta que esté desbloqueada. Si falta una decisión de Cons, avanzar en el análisis o trabajo independiente y no implementar la parte que depende de esa decisión.
- Implementar una unidad coherente en una rama separada. Incluir compatibilidad, migraciones, permisos, auditoría, recuperación y análisis de amenazas cuando apliquen.
- En cambios de código, compilar y ejecutar pruebas unitarias, integración, navegador y E2E según el alcance; antes de integrar deben pasar todos los checks obligatorios de main. Corregir cada fallo y repetir las pruebas afectadas. Para cambios exclusivamente documentales, validar enlaces y formato; no simular una compilación o despliegue que no cambie el producto.
- Cuando la tarea afecte al runtime, desplegarla en el entorno de pruebas acordado después de pasar los checks, verificar health y los flujos tocados, y guardar evidencia. La evidencia de staging no se presenta como producción; una publicación o despliegue en producción requiere autorización explícita.
- Abrir una PR por unidad coherente con criterios de aceptación y resultados de prueba. Esperar los checks requeridos, corregir lo que falle y fusionar cuando las protecciones permitan la integración. Eliminar la rama solo si GitHub no lo hizo automáticamente.
- Antes de retirar un punto de esta hoja, integrar el cambio con evidencia y migrar la descripción de la capacidad terminada a su guía funcional y al [catálogo de capacidades implementadas](CAPACIDADES_IMPLEMENTADAS.md).
- Actualizar esta hoja al cerrar una tarea: retirar el punto terminado, reordenar lo que reste y registrar solo dependencias o decisiones aún abiertas. No incluir secretos ni datos personales en commits, PRs o evidencias.

## Evidencia y reglas de entrega

- Cada cierre debe enlazar PR, commit, informe, ejecución o prueba reproducible. No incluir secretos ni datos personales en la evidencia.
- Para cambios de código, exigir en el PR los checks de main: verify, browser, security, postgresql, image y e2e / e2e. Corregir los fallos antes de integrar; documentar explícitamente los checks omitidos y la causa.
- Las pruebas locales, CI, staging y producción son niveles de evidencia distintos. Un resultado de uno no se presenta como prueba de otro. La suite oficial de OpenID no certifica por sí sola el servidor.
- Despliegues, cambios de protección o configuración de GitHub, uso de credenciales de publicación y releases requieren decisión/autorización de Cons según corresponda.
- Conservar informes fechados, auditorías, ADR y logs como evidencia; la lista de trabajo pendiente se mantiene únicamente aquí.
