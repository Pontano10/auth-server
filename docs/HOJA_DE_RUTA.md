# Hoja de ruta de Auth Server

- **Estado:** vigente y única fuente de prioridades.
- **Revisión:** 29 de octubre de 2026.
- **Base revisada:** `main` en `48be06d`.

Este documento consolida el estado del producto, las tareas aún abiertas del plan de identidad, las propuestas válidas del informe *Propuestas Auth Server* (28-10-2026) y las brechas de capacidades que ese informe compara con otros proveedores. El HTML se trata como entrada de propuestas: sus estados y comparaciones son una instantánea, no evidencia del estado actual del código ni una orden de implementar todas sus ideas.

Es el único backlog vigente. El [plan de identidad del 15-10](PLAN_ACCION_IDENTIDAD_2026-10-15.md), su JSON y [PLAN_ACCION_ESTADO.md](PLAN_ACCION_ESTADO.md) conservan el diseño y las evidencias históricas; no se usan para decidir el siguiente trabajo.

## 1. Criterios y estados

- **Hecho:** está en `main` y tiene evidencia técnica enlazada o comprobable. No implica despliegue ni certificación.
- **Pendiente:** trabajo aprobado para cerrar producto, seguridad u operación.
- **Decisión pendiente:** requiere una decisión de Cons antes de cambiar configuración, publicar o ampliar el alcance.
- **Candidato:** propuesta válida, aún sin compromiso ni fecha; solo pasa a pendiente al existir consumidor, necesidad y aceptación acordada.
- **Aparcado:** no se inicia hasta que un consumidor lo solicite explícitamente.
- **Opcional:** evaluación externa que requiere decisión y presupuesto de Cons.

La prioridad se decide por necesidad de un consumidor real, reducción de riesgo, impacto operativo y coste. La paridad con un proveedor comercial no basta por sí sola. Todo cambio de protocolo debe tener perfil, amenazas, pruebas de interoperabilidad y documentación; toda función administrativa debe tener permisos, auditoría y pruebas de abuso.

## 2. Estado del producto en `main`

| Área | Entregado |
| --- | --- |
| OAuth/OIDC | Código + PKCE, refresh por familias, revocación, introspección, logout y Back-Channel Logout con outbox; `client_credentials`, `private_key_jwt`, PAR, pairwise, Resource Indicators, algoritmo y claims por cliente, y **Token Exchange RFC 8693** ([guía](TOKEN_EXCHANGE.md)). El HTML del 28-10 todavía lo marcaba como ausente. |
| Identidad y acceso | Verificación y recuperación de correo/contraseña/factores, correo y tarjeta como factores, passkeys, TOTP, reposición administrativa de TOTP con dos superadmins, comprobación de contraseñas filtradas, aviso de acceso nuevo y step-up por acceso inusual. |
| Autoservicio y administración | Datos reales del portal, actividad y auditoría, gestión de passkeys, atributos y claims por aplicación, invitaciones de registro, importación/exportación de configuración y descarga/anonimización de datos personales. Véanse [TOTP](TOTP.md), [atributos e invitaciones](ATRIBUTOS_E_INVITACIONES.md), [notificaciones](IDENTITY_NOTIFICATIONS.md) y [privacidad](PRIVACIDAD.md). |
| Portal y contratos | Catálogo automático de capacidades, BFF, rewrap de claves con step-up y flujos de autoservicio. R1-1 a R1-4 y R1-7 a R1-8 se consideran completados según la evidencia de esta rama. |
| Calidad | CI con tests, cobertura mínima del 90 % en líneas y ramas, SpotBugs, PostgreSQL, navegador, secretos, vulnerabilidades y SBOM. El E2E intermitente del login del portal se estabilizó el 29-10 (R0-7). La suite oficial de OpenID se ejecutó localmente con avisos/omisiones y revisión manual; no acredita certificación. |
| Operación | Script del monorepo para despliegue de auth-server y portal, métricas, alertas, rotación de claves, retención, copia externa y restauración probada en staging. La recuperación completa hasta `healthy` aún no tiene cronometraje RTO de extremo a extremo; staging sigue siendo entorno de pruebas. |

**Corrección de estado:** R1-9 no está “empezado” en conjunto. TOTP, recuperación administrativa, HIBP, avisos de acceso nuevo, transferencia de configuración y atributos/claims ya aparecen implementados. Las invitaciones y los derechos de acceso/borrado RGPD también están en el código, aunque no figuraban como entregas explícitas en la hoja anterior. No se vuelve a planificar ese trabajo; se actualizan sus referencias y evidencia en este documento.

### Trazabilidad de las 24 propuestas del HTML

| Propuestas | Resultado en esta hoja |
| --- | --- |
| 1–4: TOTP, reposición de TOTP, HIBP y aviso de nuevo acceso | Implementadas; quedan registradas como entregadas en R1-9. |
| 5: recordar dispositivo saltando MFA | Candidato en el apartado 4; el selector de cuentas recordadas no lo implementa. |
| 6: revisión de seguridad en Mi perfil | Parcial: el autoservicio está hecho (R1-4); el checklist sigue como candidato. |
| 7–8: marca/idiomas y política de contraseña por aplicación | Candidatos del apartado 4. |
| 9: tablero ASVS del portal | Parcial: R2-2 cubre la matriz y evidencia; la interfaz del tablero sigue como candidato. |
| 10: catálogo de capacidades | Implementado en R1-1. |
| 11: exportar/importar configuración | Implementado y registrado en R1-9. |
| 12: envío de auditoría a SIEM/syslog/HTTP | Candidato del apartado 4. |
| 13: atributos y claims personalizados | Implementados y registrados en R1-9; el texto previo decía erróneamente que eran lo siguiente. |
| 14–15: invitaciones y derechos RGPD | Implementados en `main`; se añaden aquí como entregas para que no se pierda su trazabilidad. |
| 16: Token Exchange | Implementado (RFC 8693); el HTML es anterior a su integración. |
| 17–18: Device Authorization Grant y login por enlace/código | Candidatos del apartado 4. |
| 19: detección de riesgo | Parcial: hay step-up por acceso inusual; la puntuación ampliada propuesta sigue siendo candidata. |
| 20–23: suplantación, grupos/organizaciones, hooks y registro dinámico de clientes | Candidatos del apartado 4, sujetos a consumidor y análisis de riesgo. |
| 24: DPoP, federación, SCIM y SAML | DPoP/federación/SCIM aparcados en R4; SAML se añade solo si un consumidor lo necesita. |

## 3. Trabajo comprometido

### R0. Cerrar decisiones de gobierno

| Id | Prioridad | Trabajo | Criterio de cierre | Estado |
| --- | --- | --- | --- | --- |
| GOV-01 | P1 | Confirmar si GitHub permite activar *private vulnerability reporting* en el repositorio privado y activarlo si está disponible. | Configuración comprobada; si la función no está disponible, dejar registrada la limitación y el canal alternativo. | Decisión/acción de Cons pendiente |

### R1. Producto listo para un consumidor

| Id | Prioridad | Trabajo | Criterio de cierre | Estado |
| --- | --- | --- | --- | --- |
| R1-5 | P1 | Validar `auth-rs-lib` desde un consumidor independiente y completar el flujo de versión candidata/publicada del monorepo. Se mantiene el módulo Java 8 para clientes antiguos. | Consumidor externo compila e integra la versión candidata con la matriz de compatibilidad documentada; credenciales y publicación se ejecutan por el proceso autorizado. | Pendiente; la decisión sobre Java 8 está tomada |
| R1-6 | P1 | Cerrar la decisión sobre los techos globales de sesión: configurables o límites fijos documentados. Revisar la guía y el comportamiento actual para eliminar contradicciones entre servidor y portal. | Decisión de Cons registrada; valores efectivos y precedencia global/aplicación/cliente documentados y cubiertos por pruebas. No añadir configuración hasta acordarla. | Decisión pendiente; revisar [SESSION_SECURITY.md](SESSION_SECURITY.md) y el [PR #103](https://github.com/construk/auth-server/pull/103) |

R1-1 a R1-4 y R1-7 a R1-9 se registran como entregados en la sección anterior. Las funciones del HTML ya implementadas no son tareas futuras.

### R2. Evidencia de seguridad y revisión independiente

| Id | Prioridad | Trabajo | Criterio de cierre | Estado |
| --- | --- | --- | --- | --- |
| R2-1 | — | Mantener ASVS L2 como objetivo inicial; L3 solo después de cerrar L2. | Decisión documentada. | Hecho |
| R2-2 | P1 | Clasificar los 333 controles ASVS 5.0.0: aplica/no aplica/cumple/no cumple/no verificado, con justificación y evidencia por control aplicable. | No quedan controles “por determinar”; cada afirmación de cumplimiento enlaza a una prueba, configuración o revisión reproducible. | Pendiente |
| R2-3 | P1 | Revisar código sensible (tokens, sesiones, recuperación, BFF y MFA) y hacer triage de las 176 observaciones SAST diferidas. | Cada hallazgo tiene decisión trazable: corregido con prueba, falso positivo justificado, duplicado enlazado o riesgo residual con responsable y aceptación. | Pendiente |
| R2-4 | — | Mantener cobertura de ramas y líneas por encima del 90 %. | Los gates obligatorios siguen verdes; el último resultado registrado es 91,168 % de ramas. | Hecho; mantener como gate |
| R2-5 | P3 | Evaluar pentest independiente o certificación oficial de OpenID. | Cons elige alcance, proveedor y presupuesto; los resultados y límites se documentan por separado. | Opcional, decisión de Cons |

El panel ASVS del HTML (#9) no forma parte de R2-2: primero se estabiliza la matriz y su evidencia. Mostrar porcentajes sin el detalle de aplicabilidad no cierra este control.

### R3. Validar ConsGest y preparar una candidata de release

| Id | Prioridad | Trabajo | Criterio de cierre | Estado |
| --- | --- | --- | --- | --- |
| R3-1 | P1 | Probar en el entorno de pruebas de ConsGest los flujos reales contra `auth.construk.es`: login, MFA, logout, renovación/caducidad y revocación. | Informe reproducible con versiones, configuración, casos y fallos; sin secretos. Diferenciar CI/local de staging y de producción. | Pendiente de aceptación del consumidor |
| R3-2 | P1 | Cronometrar una recuperación completa desde la indisponibilidad hasta `healthy`. | Evidencia de inicio/fin, pasos, datos restaurados y resultado; cumplir RTO ≤ 30 min o registrar un objetivo revisado por Cons. | Pendiente |
| R3-3 | P1 | Ensayar actualización entre versiones con datos representativos. | Migraciones y rollback documentados; sesiones válidas se conservan y las revocadas no reaparecen. | Pendiente |
| R3-4 | P2 | Proponer fecha de `0.1.0` cuando R1–R3 estén aceptadas. | Decisión explícita de Cons y checklist de release en verde. Claude no publica la release. | Aplazado hasta cerrar R3 |

## 4. Candidatos de producto y brechas de ecosistema

Son propuestas sintetizadas del HTML y de su comparación de capacidades. **No son una promesa de paridad** ni se ordenan por el número de proveedores que las ofrezcan. Se promueven a trabajo comprometido cuando haya consumidor, caso de uso, responsable y criterios de aceptación.

| Área | Capacidad candidata | Estado/condición para activarla |
| --- | --- | --- |
| Seguridad de cuenta | Dispositivo de confianza para omitir MFA durante un periodo | Candidato de alto riesgo: requiere modelo de amenazas, revocación y recuperación; decidir si la reducción de garantía es aceptable. El selector de cuentas recordadas no equivale a confiar en un dispositivo. |
| Seguridad de cuenta | Revisión de seguridad en “Mi cuenta” | Candidato. R1-4 ya ofrece autoservicio, pero no el checklist consolidado de correo, factores, passkeys, sesiones y accesos de la propuesta. Activar si los usuarios necesitan guía accionable. |
| Seguridad de cuenta | Detección de riesgo avanzada | Candidato. Ya existe step-up por acceso inusual; puntuación por IP/país, viaje imposible o automatización sería una ampliación que exige señales fiables, privacidad, umbrales y estrategia frente a falsos positivos. |
| Experiencia | Marca y textos por aplicación e idiomas | Candidato si varias aplicaciones necesitan identidad visual o traducciones propias; especificar login, correos, consentimiento y fallbacks. |
| Experiencia | Inicio por enlace/código de correo | Candidato si ConsGest tiene usuarios ocasionales que lo requieran. No confundir con passkeys ni debilitar MFA/políticas de nivel. |
| Políticas | Política de contraseña por aplicación | Candidato si hay requisitos distintos por aplicación; definir precedencia, migración, efectos sobre cambio/recuperación y compatibilidad con la política global. |
| Administración | Envío de auditoría a SIEM/syslog/HTTP | Candidato si hay requisito de respuesta a incidentes. Acordar autenticación, reintentos, orden, retención, privacidad y comportamiento cuando el destino falla; la tabla local sigue siendo evidencia primaria. |
| Administración | Panel de cumplimiento ASVS | Candidato posterior a R2-2. Debe mostrar estado y vínculo a evidencia, no sustituir la matriz versionada ni declarar certificación. |
| OAuth | Device Authorization Grant, [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) | Candidato si hay CLI, TV o dispositivo sin navegador/teclado adecuados. Definir límites de polling, caducidad, aprobación explícita y abuso de códigos. |
| OAuth | Dynamic Client Registration y gestión, [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591) / [RFC 7592](https://www.rfc-editor.org/rfc/rfc7592) (Experimental) | Candidato solo si clientes de terceros deben registrarse por API. El alta administrativa estática es la opción actual; no abrir registro sin controles de confianza y abuso. |
| OAuth/OIDC | DPoP, [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) | **Aparcado (R4)** hasta que un consumidor necesite tokens ligados a clave y se pueda validar también el soporte del resource server/SDK. |
| Federación de login | Conectar auth-server como RP con IdP externos OIDC o SAML 2.0 ([referencia SAML de OASIS](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-tech-overview-2.0.html)) | **Aparcado (R4)** hasta identificar proveedor y flujo empresarial; decidir mapeo de identidades, alta, MFA, logout y aprovisionamiento. SAML se añade solo si ese proveedor lo requiere. |
| Federación de confianza | [OpenID Federation 1.1](https://openid.net/specs/openid-federation-1_1.html) para establecer confianza y resolver metadatos entre entidades | Candidato distinto del login social/empresarial; solo si hay una federación multi-organización concreta ([catálogo de especificaciones finales OIDF](https://openid.net/developers/specs/)). |
| Aprovisionamiento | SCIM 2.0 ([RFC 7643](https://www.rfc-editor.org/rfc/rfc7643) / [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)) | **Aparcado (R4)** hasta que un directorio consumidor exija ciclo de vida automatizado; revisar erratas/extensiones vigentes y decidir tenant, propiedad de atributos, conflictos y borrado. |
| Organización | Organizaciones, grupos y roles heredados | Candidato cuando exista un escenario multiempresa; requiere modelo de tenant, aislamiento de datos y autorización en cada API. SCIM por sí solo no crea este modelo. |
| Soporte | Suplantación de usuario con auditoría | Candidato de alto riesgo solo ante necesidad de soporte; requerir step-up, duración corta, aviso visible, alcance limitado y auditoría inmutable. |
| Extensibilidad | Hooks/acciones en login o emisión de token | Candidato de baja prioridad. Requiere decidir configuración declarativa frente a código ejecutable, aislamiento, límites, fallos y protección de claims/controles OIDC. |
| Señales | CAEP 1.0 y OpenID Shared Signals Framework (SSF) 1.0 ([especificaciones finales OIDF](https://openid.net/wg/sharedsignals/specifications/)) | Candidato cuando un segundo sistema necesite intercambiar eventos de sesión/riesgo en tiempo casi real. No duplicar la revocación y el logout ya existentes sin un perfil de interoperabilidad. |
| Escala | Varias instancias desplegadas en staging | Condicionado a que ConsGest o un segundo consumidor necesite HA. El ensayo de clúster en CI no equivale a despliegue multi-instancia en staging. |

**Ya cubierto frente a la comparación del HTML:** Token Exchange RFC 8693 está implementado ([TOKEN_EXCHANGE.md](TOKEN_EXCHANGE.md)); no debe volver a aparecer como gap. TOTP, HIBP, aviso de acceso nuevo, atributos/claims, invitaciones y transferencia de configuración también están en `main`. Los derechos de descarga y anonimización RGPD están implementados; mantener sus pruebas y documentación, sin reabrirlos como propuesta nueva.

## 5. Orden recomendado

1. **Sincronizar evidencia y decisiones:** esta hoja sustituye los estados contradictorios del corte anterior; Cons cierra GOV-01 y decide R1-6.
2. **En paralelo:** R1-5 (consumidor independiente del SDK) y R2-2 (matriz ASVS L2).
3. **Cerrar seguridad:** R2-3, triage individual y revisión de zonas sensibles; mantener los gates R2-4.
4. **Aceptar el consumidor y la operación:** R3-1, R3-2 y R3-3 con evidencia de staging.
5. **Release:** llevar a Cons la decisión R3-4 solo después de las puertas anteriores.
6. **Candidatos del apartado 4:** no empiezan por defecto; cada uno se incorpora con una petición real, decisión de alcance, aceptación y pruebas.

## 6. Decisiones reservadas a Cons

1. Activar *private vulnerability reporting* (GOV-01), si está disponible.
2. Definir si los techos de sesión son configurables (R1-6).
3. Proporcionar/autorizar credenciales y proceso para publicación candidata del SDK; mantener Java 8 para clientes antiguos.
4. Elegir pentest o certificación OpenID oficial y aprobar su alcance/coste (R2-5).
5. Aprobar fecha de `0.1.0` después de R3.
6. Convertir cualquier candidato de R4 en trabajo solo tras concretar consumidor y necesidad.

## 7. Evidencia y reglas de entrega

- Cada cierre enlaza PR, commit, informe o ejecución verificable. Una afirmación de CI no se presenta como despliegue; staging no se presenta como producción.
- Antes de fusionar cambios de código se exigen los checks obligatorios de `main`: `verify`, `browser`, `security`, `postgresql`, `image` y `e2e / e2e`.
- Una release publicada, un cambio en GitHub que requiera decisión de Cons o un cambio en el entorno del VPS necesita su autorización correspondiente.
- El material fechado de [history/](history/README.md), auditorías, el [dossier de seguridad](security/ACCEPTANCE_DOSSIER_2026-10-22.md) y los [ADR](adr/) conservan evidencia y decisiones; no son backlogs paralelos.
