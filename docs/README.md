# Documentación de Auth Server

La documentación separa el trabajo abierto de las capacidades ya entregadas. La [hoja de ruta](HOJA_DE_RUTA.md) es la única lista vigente de tareas pendientes y decisiones; el [catálogo de capacidades implementadas](CAPACIDADES_IMPLEMENTADAS.md) describe lo que ya existe y enlaza con sus guías técnicas.

## Estado y planes

| Documento | Uso |
| --- | --- |
| [HOJA_DE_RUTA.md](HOJA_DE_RUTA.md) | Única hoja vigente: trabajo pendiente, prioridades, decisiones, instrucciones de ejecución y evidencia de entrega |
| [CAPACIDADES_IMPLEMENTADAS.md](CAPACIDADES_IMPLEMENTADAS.md) | Inventario funcional de capacidades terminadas y enlaces a su documentación |
| [PLAN_ACCION_ESTADO.md](PLAN_ACCION_ESTADO.md) | Registro histórico de cierres, configuraciones y evidencias fechadas |
| [PLAN_ACCION_IDENTIDAD_2026-10-15.md](PLAN_ACCION_IDENTIDAD_2026-10-15.md) | Diseño histórico del plan inicial de identidad |
| [ENSAYOS_OPERATIVOS.md](ENSAYOS_OPERATIVOS.md) | Guion de ensayos de recuperación cronometrada, actualización/rollback y validación con ConsGest |
| [PRUEBAS_DE_CARGA.md](PRUEBAS_DE_CARGA.md) | Ensayos de carga con k6 desde varios PC contra un entorno aislado del VPS, e [historial](../tests/carga/historial/README.md) por versión |
| [plan/estado.md](plan/estado.md) | Punto de reanudación de las sesiones de IA |
| [plan/entradas/](plan/entradas/README.md) | Necesidades que piden otros proyectos (STARGOLD, …) y su estado |
| [plan/decisiones-por-defecto.md](plan/decisiones-por-defecto.md) · [plan/deuda-pruebas.md](plan/deuda-pruebas.md) | Decisiones tomadas por defecto por la IA y pruebas aplazadas |
| [guias/metodo-ia.md](guias/metodo-ia.md) | Cómo se trabaja con la IA en este repositorio (CLAUDE.md, comandos, revisores) |
| [guias/uso-eficiente.md](guias/uso-eficiente.md) | Pautas para gastar menos contexto y tokens |
| [plan/](plan/) | Diseños y backlogs de fases anteriores |
| [history/](history/README.md) y [audit/](audit/) | Informes fechados y resultados de auditoría |

## Funcionalidad del servidor

| Documento | Qué cubre |
| --- | --- |
| [OIDC_CONFIGURATION.md](OIDC_CONFIGURATION.md) | Perfil OIDC, formato de access token por cliente y transacciones de autenticación |
| [OIDC_CONFORMANCE.md](OIDC_CONFORMANCE.md) | Preparar y ejecutar la suite oficial de OpenID en local |
| [BACKCHANNEL_LOGOUT.md](BACKCHANNEL_LOGOUT.md) | Back-Channel Logout mediante outbox |
| [CLIENT_CREDENTIALS.md](CLIENT_CREDENTIALS.md) | client_credentials para identidades de servicio |
| [APPS_NATIVAS.md](APPS_NATIVAS.md) | Nota de diseño: app nativa (móvil) con access token junto a la sesión web del backend |
| [ADMINISTRACION_POR_MAQUINAS.md](ADMINISTRACION_POR_MAQUINAS.md) | API de máquina: el backend de una aplicación gestiona sus personas y grupos (bloqueo, sesiones, roles, catálogo de roles, atributos, invitaciones, grupos) |
| [PERFIL_DESDE_LA_APLICACION.md](PERFIL_DESDE_LA_APLICACION.md) | API de cuenta y acciones de cuenta: la aplicación gestiona el perfil de la persona y la envía a Auth Server para lo delicado, con vuelta |
| [EVENTOS_DE_USUARIO.md](EVENTOS_DE_USUARIO.md) | Webhook firmado de eventos de ciclo de vida de usuario |
| [TOKEN_EXCHANGE.md](TOKEN_EXCHANGE.md) | Intercambio de tokens, RFC 8693 |
| [SESSION_SECURITY.md](SESSION_SECURITY.md) | Seguridad de sesión por nivel global, aplicación y cliente |
| [STEP_UP_PARA_CLIENTES.md](STEP_UP_PARA_CLIENTES.md) | Contrato de step-up para aplicaciones cliente: `acr`, `acr_values`, `max_age` y `auth_time` |
| [AISLAMIENTO_ENTRE_APLICACIONES.md](AISLAMIENTO_ENTRE_APLICACIONES.md) | Qué comparte una persona entre aplicaciones de la misma instalación y cuándo separar |
| [IDENTITY_NOTIFICATIONS.md](IDENTITY_NOTIFICATIONS.md) | Notificaciones seguras de identidad |
| [EMAIL_VERIFICATION.md](EMAIL_VERIFICATION.md) | Verificación y cambio del correo |
| [LIMITES_POR_AMBITO.md](LIMITES_POR_AMBITO.md) | Límites y restricciones cliente > aplicación > global, topes globales y MFA obligatorio |
| [PASSWORD_RECOVERY.md](PASSWORD_RECOVERY.md) | Recuperación de contraseña |
| [FACTOR_RECOVERY.md](FACTOR_RECOVERY.md) | Recuperación de factores MFA |
| [RECOVERY_UX.md](RECOVERY_UX.md) | Experiencia y aceptación de la recuperación |
| [MFA.md](MFA.md) | Verificación en dos pasos: métodos y su nivel, política por ámbito y rol, varios factores |
| [WEBAUTHN.md](WEBAUTHN.md) | Passkeys (WebAuthn) |
| [METODOS_DE_INICIO.md](METODOS_DE_INICIO.md) | Qué formas de entrar ofrece el login por ámbito y cuál va primero |
| [EMAIL_LOGIN.md](EMAIL_LOGIN.md) | Entrar con un código por correo |
| [FEDERACION.md](FEDERACION.md) | Entrar con un proveedor OIDC externo |
| [TOTP.md](TOTP.md) | App autenticadora (TOTP) y comprobación de contraseñas filtradas |
| [ATRIBUTOS_E_INVITACIONES.md](ATRIBUTOS_E_INVITACIONES.md) | Atributos personalizados, claims e invitaciones |
| [GRUPOS.md](GRUPOS.md) | Grupos de usuarios: roles heredados y atributos de grupo en el token |
| [MULTIGRUPO.md](MULTIGRUPO.md) | Un grupo activo por sesión (p. ej. un pool de base de datos por cliente) y cambio sin volver a entrar |
| [PERMISOS_ADMINISTRADORES.md](PERMISOS_ADMINISTRADORES.md) | Qué puede y qué no puede hacer un administrador de aplicación frente al superadmin |
| [AUDITORIA_EXTERNA.md](AUDITORIA_EXTERNA.md) | Envío opcional de la auditoría a un colector externo por HTTP |
| [DEVICE_AUTHORIZATION.md](DEVICE_AUTHORIZATION.md) | Autorización de dispositivos sin navegador (RFC 8628) |
| [MARCA_POR_APLICACION.md](MARCA_POR_APLICACION.md) | Título, color, logo y mensaje del inicio de sesión por aplicación |
| [PRIVACIDAD.md](PRIVACIDAD.md) | Datos personales, derechos de acceso, borrado y anonimización |
| [POLITICA_PRIVACIDAD.md](POLITICA_PRIVACIDAD.md) | Borrador de la política de privacidad pública |
| [TRANSFERENCIA_CONFIGURACION.md](TRANSFERENCIA_CONFIGURACION.md) | Exportación/importación de configuración, vista previa, secretos y límites |
| [MFA_MANUAL_MATRIX.md](MFA_MANUAL_MATRIX.md) | Matriz de pruebas manuales de MFA |
| [PORTAL_REDISENO.md](PORTAL_REDISENO.md) | Rediseño del portal de administración |

## Portal, catálogo y contratos

| Documento | Qué cubre |
| --- | --- |
| [capabilities.json](capabilities.json) | Mapeos Spring, capacidades, rutas del portal, clasificación API-only y evidencias; validadores npm run verify:capabilities y npm run verify:contracts |
| [README del portal-admin](../apps/portal-admin/README.md) | Desarrollo, configuración y validación del portal |

## Operación y publicación

| Documento | Qué cubre |
| --- | --- |
| [OPERATIONS.md](OPERATIONS.md) | Secretos, despliegue, staging, métricas, rotación de claves, copias y rollback |
| [RELEASES.md](RELEASES.md) | Procedimiento de release |
| [CHANGELOG.md](../CHANGELOG.md) | Cambios por versión |
| [deploy/](../deploy/) | Configuraciones de staging y despliegue |
| [deploy/dev/](../deploy/dev/README.md) | Entorno de desarrollo local ya configurado desde `config/apps/` (P2.17) |

## Seguridad

| Documento | Qué cubre |
| --- | --- |
| [security/SECURITY_PROGRAM.md](security/SECURITY_PROGRAM.md) | Programa de seguridad, controles ASVS 5.0.0, escenarios y evidencias |
| [security/INVENTARIO_DE_REGISTROS.md](security/INVENTARIO_DE_REGISTROS.md) | Qué se registra, dónde, formato, acceso y retención; controles ASVS V16 |
| [security/REVISION_ASVS_L3.md](security/REVISION_ASVS_L3.md) | Revisión de los 92 controles ASVS nivel 3, requisitos del navegador y lo que decide Cons |
| [security/INVENTARIO_CRIPTOGRAFICO.md](security/INVENTARIO_CRIPTOGRAFICO.md) | Algoritmos, claves y plan de migración post-cuántica |
| [security/ACCEPTANCE_DOSSIER_2026-10-22.md](security/ACCEPTANCE_DOSSIER_2026-10-22.md) | Dossier fechado de aceptación y riesgos residuales |
| [SECURITY.md](../SECURITY.md) | Cómo comunicar una vulnerabilidad |

La versión y el estado de la matriz ASVS están documentados en el programa de seguridad. No hay un nivel objetivo que Cons deba declarar: el portal estima desde los ajustes y la conformidad necesita evidencia control por control. La adaptación del cálculo a MFA, métodos de inicio y sesiones actuales sigue pendiente en P1.4-A de la hoja vigente; P2.5 recoge la vista de la matriz completa.

## Decisiones de arquitectura

Los ADR de [adr/](adr/) registran decisiones, desde el [ADR 0001](adr/0001-sesiones-concesiones-y-revocacion.md) hasta el [ADR 0021](adr/0021-politica-mfa-unificada.md).

## Evidencia

Los informes de [history/](history/README.md), las auditorías y los checks conservan su fecha y alcance. Deben distinguirse pruebas locales, CI, staging y producción; el catálogo de capacidades no sustituye la evidencia de una ejecución concreta.
