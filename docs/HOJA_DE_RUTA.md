# Hoja de ruta de Auth Server

- Estado: única lista vigente de trabajo pendiente y decisiones abiertas.
- Revisión: 30 de octubre de 2026.
- Base comprobada para la iteración actual: main, commit ca3114f (PR #135).

Este documento contiene únicamente trabajo no terminado: producto, seguridad, operación, adopción y decisiones pendientes. Las capacidades ya entregadas están descritas en [Capacidades implementadas](CAPACIDADES_IMPLEMENTADAS.md) y en sus guías funcionales; no se mantienen aquí como tareas ni como inventario.

La hoja sintetiza los asuntos abiertos que constaban en PLAN_ACCION_IDENTIDAD_2026-10-15.md, PLAN_ACCION_ESTADO.md y el informe Propuestas Auth Server.html (28-10-2026), y añade las brechas relevantes de capacidades comparadas con otros proveedores. Esos documentos se citan como antecedentes, no determinan la estructura ni el estado actual. El HTML aporta propuestas: sus estados y sus instrucciones dirigidas a sus autores no son órdenes para este proyecto ni evidencia de implementación.

## Cómo leer las prioridades

- **P1 — preparación y confianza:** trabajo de seguridad, operación y consumidor que se debe cerrar antes de considerar Auth Server listo para un uso estable o una primera publicación.
- **P2 — necesidad de consumidor:** capacidad útil cuando ConsGest u otra aplicación presente el caso de uso y acepte su alcance.
- **P3 — expansión avanzada:** trabajo costoso o de mayor riesgo, condicionado a una necesidad concreta y a decisiones de diseño.
- Un punto con condición de activación sigue pendiente y permanece en esta hoja. No se inicia solo para igualar el catálogo de otro proveedor.

## P1 — Preparar un uso real y una primera publicación

### P1.1. GOV-01 — Canal privado de vulnerabilidades

**Qué debe hacerse:** habilitar en GitHub un mecanismo privado para recibir vulnerabilidades del repositorio, o definir y publicar un canal alternativo si la función no está disponible para la organización.

**Pendiente:** Cons debe comprobar la disponibilidad desde la organización y decidir el canal. No basta con que la opción no aparezca en la API del repositorio.

**Cierre:** el canal funciona, tiene responsables y el proceso está descrito en SECURITY.md; o la limitación y el canal alternativo quedan documentados.

### P1.2. AUTH-01 — Cerrar los límites de duración de sesión

**Qué debe hacerse:** acordar si los techos de sesión son fijos o configurables y aclarar los valores efectivos y la precedencia global, aplicación y cliente. Alinear el comportamiento del servidor, el portal y SESSION_SECURITY.md.

**Pendiente:** decisión de Cons sobre los techos y la política de configuración; después, corregir contradicciones y cubrir los límites elegidos con pruebas. No introducir nuevas opciones hasta registrar esa decisión.

**Cierre:** decisión registrada, valores y precedencia documentados y pruebas que demuestran los límites.

### P1.3. SDK-01 — Validar el SDK con un consumidor independiente

**Qué debe hacerse:** integrar auth-rs-lib desde una aplicación consumidora separada del monorepo, comprobar compatibilidad y completar el flujo de versión candidata y publicación. Mantener el módulo Java 8 para los consumidores que lo necesiten.

**Pendiente:** demostrar compilación e integración fuera del propio repositorio; documentar versiones de Java soportadas; cerrar el procedimiento de distribución y la autorización de publicación. Las credenciales de Maven Central, si se usan, deben entregarse por un canal seguro y nunca guardarse en Git.

**Cierre:** consumidor independiente compila y ejecuta su integración contra la candidata; matriz de compatibilidad y procedimiento de publicación quedan documentados. Publicar requiere autorización de Cons.

### P1.4. SEC-01 — Acordar el objetivo ASVS y completar su matriz

**Qué debe hacerse:** resolver la discrepancia entre el nivel L3 indicado por [SECURITY_PROGRAM.md](security/SECURITY_PROGRAM.md) y el nivel L2 indicado por la hoja de ruta anterior. La matriz ASVS 5.0.0 tiene 345 controles: 333 con aplicabilidad POR_DETERMINAR y 12 con NO_APLICA_PROPUESTO. Acordado el objetivo, clasificar aplicabilidad y estado de cada control con justificación.

**Pendiente:** Cons debe confirmar el nivel de referencia y se deben alinear [SECURITY_PROGRAM.md](security/SECURITY_PROGRAM.md) y esta hoja. Después, revisar los 333 controles por determinar y las 12 exclusiones propuestas, aportar evidencia reproducible para cada control aplicable y asignar responsable/tratamiento a cada brecha. No declarar conformidad L2 ni L3 antes de verificarla.

**Cierre:** el nivel objetivo está acordado y coherentemente documentado; no quedan controles ni exclusiones sin revisar y cada afirmación de cumplimiento tiene evidencia localizada en el programa de seguridad.

### P1.5. SEC-02 — Triage de SAST y revisión de código sensible

**Qué debe hacerse:** revisar las áreas de emisión y validación de tokens, sesiones, recuperación de cuenta, BFF y MFA, y resolver contextualmente las 152 observaciones SAST diferidas del [inventario de seguridad](security/static-findings.csv), regenerado el 30-10-2026. El informe actual contiene 428 observaciones: 117 de prioridad 2 y 311 de prioridad 3; no registra prioridad 1 ni errores de análisis.

**Pendiente:** continuar la revisión contextual de las 152 observaciones diferidas —32 de prioridad 2 y 120 de prioridad 3— y decidir cada una como corregida con prueba, falso positivo justificado, duplicado enlazado o riesgo residual con responsable y aceptación. Los retests han cubierto los límites de colecciones de DTOs de configuración, clientes, peticiones y respuestas de administración, introspección, claims OIDC, actividad, sesiones e informes de seguridad, la copia defensiva de bytes de la foto personal, el manejo cerrado de un recuento nulo del rate limiter y la instantánea inmutable de destinos backchannel; su implementación y evidencia quedan en [SECURITY_PROGRAM.md](security/SECURITY_PROGRAM.md). No cerrar hallazgos solo por su antigüedad ni por estar fuera del umbral automático.

**Cierre:** todas las observaciones tienen una resolución trazable y la revisión de áreas sensibles deja hallazgos y riesgos residuales documentados.

### P1.6. CONS-01 — Validación de extremo a extremo con ConsGest

**Qué debe hacerse:** ejecutar con el consumidor real, en su entorno de pruebas, los flujos de login, MFA, logout, renovación, caducidad y revocación contra Auth Server. Registrar versiones, configuración sin secretos, casos y resultados.

**Pendiente:** realizar y documentar las pruebas desde ConsGest. La suite local o de CI no sustituye esta validación, y el resultado de staging no se debe presentar como producción. El estado de producción documentado el 29-10-2026 en [OIDC_CONFIGURATION.md](OIDC_CONFIGURATION.md) indica Discovery HTTP 200, excepciones Cloudflare específicas ya creadas y documento CIMD HTTP 200; el callback llega al Gateway pero no se ha completado un OAuth válido. ConsGest está saludable, pero MCP sigue deshabilitado: la metadata de recurso devuelve 404 y POST /mcp sin credenciales devuelve 403. Faltan la configuración de gateway.publicOrigin y mcp.servers.consgest, el registro de la ficha OAuth del cliente y la asignación de la audiencia. Confirmar primero que el estado sigue vigente; después, con autorización de Cons, habilitar MCP, registrar cliente/audiencia y verificar el flujo desde un DM permitido de Telegram, incluyendo autorización de la herramienta y respuesta del recurso.

**Cierre:** ConsGest acepta el informe reproducible; el flujo OAuth completo de OpenClaw llega a ConsGest con los permisos acordados, ejecuta las acciones autorizadas y conserva evidencia de errores, logout y revocación.

### P1.7. CONS-02 — Sincronizar el despliegue de ConsGest y sanear credenciales

**Qué debe hacerse:** comprobar si siguen pendientes en el repositorio de ConsGest los cambios de despliegue acordados y la retirada del fichero de credenciales mencionado en el registro anterior.

**Pendiente:** verificar el estado actual en ese repositorio; trasladar la configuración al mecanismo aprobado de secretos; retirar el fichero del árbol activo solo después de preservar los secretos necesarios y rotar cualquier credencial que haya podido quedar expuesta. Si ya se completó, enlazar la evidencia y cerrar este punto.

**Cierre:** configuración sincronizada, credenciales fuera del repositorio y rotadas cuando corresponda; evidencia revisada con el propietario. No copiar ni mostrar secretos en esta hoja.

### P1.8. OPS-01 — Medir la recuperación completa y confirmar RTO/RPO

**Qué debe hacerse:** cronometrar una recuperación completa desde la declaración de indisponibilidad hasta que el servicio restaurado está healthy, incluyendo base de datos, secretos, configuración y comprobaciones funcionales. Comprobar que la copia recuperada satisface el RPO aprobado de 24 horas.

**Pendiente:** realizar el ensayo con datos representativos y conservar hora de inicio y fin, pasos, dependencias, resultado y desviaciones. La restauración aislada de una copia en 22 segundos no mide por sí sola el RTO completo. Confirmar antigüedad de la copia y demostrar RPO ≤24 horas.

**Cierre:** la recuperación completa cumple el RTO de 30 minutos y RPO de 24 horas aprobados por Cons, o Cons registra objetivos revisados y acepta las medidas necesarias.

### P1.9. OPS-02 — Ensayar actualización, migración y rollback

**Qué debe hacerse:** actualizar entre versiones usando datos representativos y comprobar qué ocurre con migraciones, configuración, sesiones y revocaciones.

**Pendiente:** documentar respaldo previo, migraciones, criterios de interrupción y rollback; demostrar que las sesiones válidas se conservan y que las revocadas no reaparecen. Registrar qué cambios no admiten rollback directo.

**Cierre:** ensayo reproducible aceptado, con recuperación ensayada y sin pérdida de revocaciones.

### P1.10. RELEASE-01 — Decidir la primera versión 0.1.0

**Qué debe hacerse:** preparar la propuesta de versión cuando estén cerradas las tareas de preparación, seguridad y validación del consumidor.

**Pendiente:** completar el checklist de release, presentar a Cons la evidencia y obtener una decisión explícita sobre la versión y su fecha. Preparar el proceso no autoriza a publicar.

**Cierre:** Cons aprueba expresamente la publicación y todos los gates acordados están en verde.

## P2 — Cerrar brechas cuando exista un caso de uso

| Acción | Qué debe hacer y qué falta | Condición para activarla |
| --- | --- | --- |
| P2.1 — Revisión de seguridad de la cuenta | Añadir en Mi perfil un checklist accionable de correo verificado, factores, passkeys, sesiones antiguas y aplicaciones con acceso. Enlazar cada aviso a la acción correctiva disponible y evitar puntuar controles que no se puedan verificar. | Usuarios de ConsGest necesitan orientación de autoservicio. |
| P2.2 — Marca e idiomas por aplicación | Permitir definir logo, colores y textos del login, consentimiento y correos por aplicación; definir idiomas, fallbacks, sanitización y vista previa. | Varias aplicaciones necesitan experiencia visual o textos propios. |
| P2.3 — Política de contraseñas por aplicación | Definir reglas efectivas y precedencia respecto de política global y cliente; aplicarlas en alta, cambio y recuperación, y planificar el efecto en cuentas existentes. | Aplicaciones tienen requisitos de contraseña distintos. |
| P2.4 — Auditoría hacia un destino externo | Entregar eventos a SIEM por un transporte acordado (syslog o HTTP), con autenticación, reintentos, orden, protección de datos y comportamiento ante caída del destino. Mantener la auditoría local como evidencia primaria y medir pérdida/duplicación. | Existe requisito de respuesta a incidentes o centralización. |
| P2.5 — Panel ASVS | Mostrar estado, controles aplicables, brechas y enlaces a evidencia versionada; reflejar fecha y versión de la matriz y no afirmar certificación. | Después de completar SEC-01 y solo si el portal necesita esa vista. |
| P2.6 — Inicio sin contraseña por correo | Implementar código o enlace de un solo uso, con caducidad, consumo único, límites de abuso, protección frente a enumeración y política explícita de MFA y nivel de garantía. No tratarlo como equivalente a passkeys. | El consumidor tiene usuarios ocasionales y acepta el modelo de riesgo. |
| P2.7 — Device Authorization Grant, [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) | Añadir aprobación de inicio para CLI o dispositivo con entrada limitada, códigos de usuario, caducidad, polling limitado, aprobación explícita, protección contra phishing y pruebas de abuso/interoperabilidad. | Existe CLI, TV o dispositivo sin navegador o teclado adecuados. |
| P2.8 — Registro dinámico de clientes, [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591) y [RFC 7592](https://www.rfc-editor.org/rfc/rfc7592) | Diseñar registro y gestión por API, autenticación del software, límites, revisión de redirect URIs, permisos, rotación/revocación y auditoría. RFC 7592 es Experimental; acordar expresamente si se necesita. | El alta manual deja de ser viable y hay clientes automatizados de confianza. |
| P2.9 — Federación de login OIDC/[SAML 2.0](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-tech-overview-2.0.html) | Conectar Auth Server como RP/SP con un IdP externo; definir mapeo y vinculación de identidades, alta, MFA, logout, errores, aprovisionamiento y tratamiento de claims. Implementar SAML solo si el IdP elegido lo exige. | ConsGest o un cliente requiere inicio con un IdP concreto. |
| P2.10 — Aprovisionamiento [SCIM 2.0](https://www.rfc-editor.org/rfc/rfc7643) ([RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)) | Implementar los recursos y operaciones que requiera el directorio, con autorización, aislamiento, propiedad de atributos, conflictos, desactivación/borrado, paginación y pruebas de conformidad. Revisar perfil y erratas vigentes al iniciar. | Un directorio consumidor exige altas, cambios o bajas automatizados. |
| P2.11 — Riesgo avanzado de acceso | Ampliar el step-up actual solo con señales justificadas: IP o país, automatización y patrones de acceso. Definir fuentes, privacidad, retención, umbrales, falsos positivos, explicación al usuario y recuperación ante bloqueo. | El riesgo residual se demuestra con un consumidor y señales fiables. |
| P2.12 — Varias instancias en staging | Desplegar más de una instancia, validar estado compartido, balanceo, sesiones, revocación, outbox, actualizaciones y recuperación operacional. El clúster de CI no demuestra por sí solo este despliegue. | ConsGest exige alta disponibilidad o hay un segundo consumidor con ese requisito. |

## P3 — Capacidades avanzadas y de mayor riesgo

| Acción | Qué debe hacer y qué falta | Condición para activarla |
| --- | --- | --- |
| P3.1 — Dispositivo de confianza que omite MFA | Diseñar credencial de dispositivo ligada a la cuenta, vencimiento, revocación, recuperación, aviso al usuario y efecto en L1–L3; proteger registro y uso con pruebas de robo/replay. No confundirlo con recordar una cuenta en el navegador. | Cons aprueba explícitamente la reducción de garantía y existe demanda. |
| P3.2 — [DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) | Vincular access tokens a una clave del cliente, validar pruebas DPoP, nonces y replay, y coordinar soporte con SDK y resource servers. Documentar interoperabilidad y estrategia de transición; emitir tokens solo si todo el trayecto los valida. | Un consumidor necesita reducir el riesgo de replay de tokens bearer. |
| P3.3 — Organizaciones, grupos y roles heredados | Diseñar tenant y límites de aislamiento; definir pertenencia, grupos, precedencia/herencia de roles y autorización en cada API, con migración y administración. SCIM no sustituye este modelo. | Existe un escenario multiempresa real aceptado. |
| P3.4 — Suplantación de usuario para soporte | Implementar acceso temporal con step-up, motivo, alcance mínimo, aviso visible al usuario, prohibición de acciones críticas si procede, auditoría inmutable y pruebas de abuso. | Hay necesidad de soporte que no se resuelva con herramientas menos privilegiadas. |
| P3.5 — Hooks o acciones personalizables | Elegir reglas declarativas o código ejecutable; fijar aislamiento, límites de tiempo/recursos, permisos, fallos, versionado y protección de claims y controles OIDC. Empezar con un caso acotado. | Hay varios consumidores con lógica realmente variable. |
| P3.6 — [OpenID Federation 1.1](https://openid.net/specs/openid-federation-1_1.html) | Diseñar entidades, trust anchors, resolución y publicación de metadatos, políticas y renovación/revocación de confianza, con interoperabilidad y respuesta ante compromiso. Es federación de confianza entre entidades, no login social. | Participantes concretos requieren una federación multi-organización. |
| P3.7 — [CAEP y Shared Signals Framework 1.0](https://openid.net/wg/sharedsignals/specifications/) | Definir emisor/receptor, eventos, autenticación, entrega, replay, correlación, semántica de revocación y privacidad; demostrar interoperabilidad con otro participante. No duplicar logout o revocación sin un perfil claro. | Un segundo sistema necesita intercambiar señales de sesión o riesgo en tiempo casi real. |
| P3.8 — Acciones de gobierno GitHub | Revisar si conviene mantener la exigencia de que la rama esté actualizada antes de integrar. Medir su coste y evaluar alternativas compatibles con protección de main; no debilitar la protección solo para acelerar CI. | Decisión explícita de Cons tras revisar el efecto en seguridad e integración. |
| P3.9 — Evaluación externa | Elegir pentest independiente, certificación oficial de OpenID, ambos o ninguno; definir alcance, proveedor, presupuesto y qué afirmaciones permitirá hacer cada resultado. La suite local no es certificación. | Decisión y presupuesto de Cons; puede ejecutarse antes de 0.1.0 si lo considera requisito. |

## Decisiones que debe tomar Cons

1. **GOV-01:** confirmar el canal privado de vulnerabilidades en GitHub o aprobar un canal alternativo.
2. **AUTH-01:** elegir límites fijos o configurables para la duración de sesión y aprobar valores y precedencia.
3. **SDK-01:** autorizar el proceso de candidato/publicación, elegir repositorio y artefactos de distribución y proporcionar las credenciales por un mecanismo seguro.
4. **SEC-01:** confirmar si el nivel objetivo ASVS es L2 o L3; hoy SECURITY_PROGRAM.md y la hoja anterior discrepan.
5. **OPS-01:** mantener el RTO de 30 minutos/RPO de 24 horas o aprobar objetivos revisados si el ensayo demuestra que no son alcanzables.
6. **CONS-01:** autorizar la activación de MCP en ConsGest, el alta del cliente/audiencia y la configuración del Gateway; conservar las excepciones Cloudflare específicas y sin comodines.
7. **CONS-02:** confirmar si el cambio del repositorio de ConsGest y la retirada/saneamiento del fichero de credenciales siguen pendientes; validar antes que no se pierdan secretos necesarios.
8. **P3.8:** mantener o cambiar la regla de rama actualizada antes de integrar. Recomendación inicial: mantenerla hasta que un análisis demuestre que otra opción conserva la protección.
9. **P3.9:** elegir evaluación independiente y aprobar presupuesto y alcance.
10. **RELEASE-01:** aprobar o aplazar la primera publicación 0.1.0 una vez presentada la evidencia.
11. **P2/P3:** promover cada capacidad candidata solo tras identificar consumidor, necesidad, responsable, alcance, prioridad y criterios de aceptación. No hace falta decidir ahora todas las propuestas.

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
