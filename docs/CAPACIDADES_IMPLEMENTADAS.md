# Capacidades implementadas

Este catálogo describe capacidades implementadas y dirige a sus guías. Base integrada contrastada: `a4f9605` (#227, comprobado el 28-11-2026), incluidos BFF y transferencia de sesiones. Las guías señalan expresamente los cambios aún en rama, como P2.25-B, pendiente de CI e integración. Implementar no implica despliegue, certificación ni aceptación de un consumidor. Las evidencias de cada entorno se conservan por separado.

La hoja de ruta contiene exclusivamente trabajo pendiente y decisiones abiertas. Al cerrar una tarea, se actualiza esta documentación y la guía técnica correspondiente antes de retirarla de la hoja.

## Autenticación, OAuth y OpenID Connect

- **Authorization Code con PKCE y perfil OIDC.** Transacciones de login, validación de redirecciones, sesiones, cookies y controles de emisión. Véase [Configuración OIDC](OIDC_CONFIGURATION.md).
- **Refresh tokens por familias, revocación, introspección y logout.** El ciclo de vida de tokens y la coordinación de sesiones se complementan con [Back-Channel Logout](BACKCHANNEL_LOGOUT.md).
- **Back-Channel Logout con outbox.** Notificación persistente a clientes compatibles al cerrar sesiones.
- **Credenciales de servicio con client_credentials.** Emisión y aplicación de scopes, audiencias y políticas para clientes de máquina. Véase [Client Credentials](CLIENT_CREDENTIALS.md).
- **Autenticación de clientes con private_key_jwt y PAR.** Se admiten solicitudes de autorización empujadas y autenticación de cliente mediante clave privada, según la configuración del cliente.
- **Subjects pairwise y Resource Indicators.** El subject puede configurarse por cliente/sector; el token puede vincularse a una URI de recurso previamente asignada.
- **Algoritmo de firma y claims permitidas por cliente.** No se usa un fallback silencioso a otro algoritmo cuando la configuración exige uno.
- **PAR obligatorio por cliente (ASVS 10.4.13).** Además del ajuste global `AUTH_PAR_REQUIRED`, cada cliente puede exigir PAR; apagado por defecto. Véase [PAR obligatorio por cliente](OIDC_CONFIGURATION.md#par-obligatorio-por-cliente-asvs-10413).
- **Cabeceras de aislamiento e informes de CSP.** COOP `same-origin`, CORP `same-site` y CSP con `report-uri /csp-report` en servidor y portal. Véase [Cabeceras de aislamiento](OIDC_CONFIGURATION.md#cabeceras-de-aislamiento-e-informes-de-csp).
- **Tokens ligados con DPoP, RFC 9449.** Por cliente y apagado por defecto: el token lleva `cnf.jkt` y solo sirve con una prueba firmada por la clave del cliente (`/token`, `/userinfo`, introspección y SDK). Véase [Configuración OIDC](OIDC_CONFIGURATION.md#tokens-ligados-a-la-clave-del-cliente-dpop-rfc-9449).
- **Token Exchange, RFC 8693.** Intercambio de un token por otro con el perfil soportado y restricciones de audiencia documentadas en [Token Exchange](TOKEN_EXCHANGE.md).
- **Suite oficial de conformidad OpenID ejecutable en local.** La guía [OIDC Conformance](OIDC_CONFORMANCE.md) explica cómo ejecutarla. Sus resultados locales no equivalen a certificación oficial.

## Cuentas, factores y recuperación

- **Factores de acceso:** código por correo, tarjeta de coordenadas, TOTP con aplicaciones autenticadoras y passkeys/WebAuthn. Los códigos de respaldo permiten recuperar factores según sus restricciones de uso y consumo. Véanse [TOTP y contraseñas filtradas](TOTP.md), [Recuperación de factores](FACTOR_RECOVERY.md) y [Passkeys](WEBAUTHN.md).
- **Verificación en dos pasos unificada:** cada método tiene un nivel de fiabilidad según ASVS (llave FIDO2 y biometría alto; TOTP medio; tarjeta y correo bajo; push y SMS preparados sin proveedor). Una sola vista de MFA por ámbito (global, aplicación, cliente) fija si se exige, qué métodos valen, el nivel mínimo y cuántos factores distintos se piden seguidos (hasta 3); los roles de administración pueden endurecerlo. La persona elige el método de cada paso. P2.25-A (#229) conserva una prueba por método, verifica la clase de passkey aunque no sea el último factor y excluye el correo usado para entrar. P2.25-B (en rama) enseña antes de guardar qué cuentas se quedarían sin método y nunca deja fuera del portal a quien cambia ni a todos los superadministradores. El MFA de un proveedor externo nunca cuenta. Véase [MFA](MFA.md).
- **Métodos de inicio por ámbito:** en global, aplicación y cliente se elige qué formas de entrar ofrece el login (contraseña, llave de acceso, código por correo, cada proveedor externo) y cuál se muestra primero, con herencia y origen de cada valor. El servidor rechaza lo que el cliente no ofrece. Véase [Métodos de inicio](METODOS_DE_INICIO.md).
- **El correo como segundo paso, activable por ámbito:** interruptor global con excepciones por aplicación o cliente (cliente > aplicación > global); apagado, el segundo factor es TOTP o passkey. Véase [Entrar con un código por correo](EMAIL_LOGIN.md#el-código-por-correo-como-segundo-paso).
- **Recuperación administrativa de TOTP:** reposición aprobada por dos superadministradores, con evidencia de auditoría.
- **Límites por ámbito (cliente > aplicación > global) con topes globales:** intentos fallidos, bloqueo, caducidad y MFA obligatorio se ajustan por aplicación y cliente dentro de los topes del nivel global. La contraseña es única por usuario y su fortaleza e historial son globales. Véase [Límites por ámbito](LIMITES_POR_AMBITO.md).
- **Contraseñas filtradas:** comprobación con HIBP usando k-anonimato en los flujos de creación o cambio de contraseña.
- **Verificación y cambio de correo:** véase [Verificación de correo](EMAIL_VERIFICATION.md).
- **Recuperación de contraseña y de factores:** enlaces de uso controlado, comprobaciones de seguridad y flujos separados para cada finalidad. Véanse [Recuperación de contraseña](PASSWORD_RECOVERY.md), [Recuperación de factores](FACTOR_RECOVERY.md) y [UX de recuperación](RECOVERY_UX.md).
- **Reautenticación y step-up:** operaciones privilegiadas requieren el nivel de autenticación aplicable; el acceso inusual puede provocar step-up. Las aplicaciones cliente pueden pedirlo por petición con `max_age`, `prompt=login` y `acr_values`, y comprobarlo con los claims `auth_time`, `amr` y `acr`. Véase [Step-up para aplicaciones cliente](STEP_UP_PARA_CLIENTES.md).
- **Avisos de identidad:** notificación de nuevo acceso y eventos relevantes con manejo de datos y entrega documentados en [Notificaciones de identidad](IDENTITY_NOTIFICATIONS.md).

## Sesiones, autoservicio y privacidad

- **Niveles de seguridad L1–L3** y duración máxima e inactividad de sesión configurables por ámbito, con precedencia cliente > aplicación > global. `/authorize` exige autenticación nueva al superar los valores efectivos; el portal distingue el ajuste heredado del máximo impuesto por servidor. El PR #227 integrado añade los tiempos del cliente al BFF por HTTP y la transferencia de perfiles, valores propios y herencia. Véase [Seguridad de sesión](SESSION_SECURITY.md).
- **Autoservicio de la cuenta:** consultar y revocar sesiones, revisar historial de accesos, administrar passkeys y cambiar contraseña.
- **Revisión de seguridad de la cuenta** en Mi perfil: lista de correo verificado, segundo factor, sesiones sin uso reciente y permisos dados, con acceso directo a la acción correctiva.
- **Autorización de dispositivos (RFC 8628):** CLI o dispositivos sin navegador piden un código y la persona lo aprueba en otro dispositivo. Véase [Autorización de dispositivos](DEVICE_AUTHORIZATION.md).
- **Marca por aplicación en el login:** título, color, logo, mensaje, pie y paleta de colores (tema claro y oscuro) configurables por la superadministración, con título y mensaje propios en español e inglés si se quiere. Véase [Marca por aplicación](MARCA_POR_APLICACION.md).
- **Atributos personalizados por aplicación y claims.** Véase [Atributos e invitaciones](ATRIBUTOS_E_INVITACIONES.md).
- **Administración de personas y grupos por clientes de máquina (P2.15, P2.23):** bloquear/desbloquear, cerrar sesiones, alta, quitar de la aplicación, roles, atributos, recuperación de contraseña, invitaciones (enviar, listar y anular las pendientes de su aplicación) y grupos propios, con token `client_credentials` y un scope por operación; acceso cruzado denegado y errores con código estable (`{"error":"…"}`). Con `roles.write` (P2.27), también el catálogo de roles: crear, renombrar, describir, borrar si no se usan y sincronizar sin borrar nunca. Con `clients.redirects` (P2.31), añadir y quitar redirecciones HTTPS exactas de los clientes de su aplicación, con tope, sin tocar la última ni clientes `pairwise`, y auditadas. Con `brands.write` (P2.30), las marcas de entidad del login, elegidas por el dominio de la redirección ya validada ([Marca por aplicación](MARCA_POR_APLICACION.md#marcas-de-entidad-p230)). Véase [Administración por máquinas](ADMINISTRACION_POR_MAQUINAS.md).
- **Perfil desde la aplicación (P2.27):** API de cuenta con el token de la persona (scope `account`, audiencia de cuenta de su aplicación; el correo solo con el scope `email` y el teléfono solo con `phone`, DA-34) para datos personales, foto, sesiones y permisos dados a esa aplicación; contraseña, correo, MFA, passkeys y privacidad por acciones de cuenta que llevan al perfil del portal con la marca de la aplicación y vuelta a ella. Apagado por defecto. Véase [Perfil desde la aplicación](PERFIL_DESDE_LA_APLICACION.md).
- **Multigrupo (P2.22):** por cliente, un grupo activo por sesión elegido en el login o pedido por la aplicación, y cambio de grupo al renovar el token sin volver a entrar; apagado por defecto. Véase [Multigrupo](MULTIGRUPO.md).
- **Eventos de usuario por webhook (P2.14):** `user.blocked`, `user.unblocked`, `user.deleted`, `user.email_changed`, `user.email_verified`, firmados con HMAC y desde la outbox; apagado por defecto. Opcionalmente (P2.27) eventos de roles: `role.created`/`updated`/`deleted`, `user.roles_changed` y `group.roles_changed`. Véase [Eventos de usuario](EVENTOS_DE_USUARIO.md).
- **Registro abierto por aplicación (P2.13):** correo primero, enlace de 24 h, rol por defecto, límites por IP/correo/aplicación y respuesta uniforme; apagado por defecto. En el mismo navegador, la persona vuelve ya autenticada a su aplicación (P2.19). Véase [Registro abierto](REGISTRO_ABIERTO.md).
- **Cliente propio sin pantalla de consentimiento:** marca por cliente, apagada por defecto y reservada al superadministrador global; el consentimiento se registra igualmente. Véase [Configuración OIDC](OIDC_CONFIGURATION.md).
- **Registro por invitación:** enlace de alta y controles del flujo de invitación; no se habilita registro abierto por defecto. Tras el alta o la aceptación se muestra la confirmación y un enlace de vuelta si la aplicación tiene una sola portada HTTPS entre las URLs de vuelta de cierre de sesión. Si no hay una portada inequívoca, se ofrece el portal de cuenta.
- **Derechos de datos personales:** descarga de datos y solicitud de borrado/anonimización con aprobación y auditoría. Véase [Privacidad y RGPD](PRIVACIDAD.md).
- **Borrado con rastro conservado (AR-8, P2.32):** por aplicación, al borrar una cuenta se aparta su identificación mínima y sus accesos (IP, navegador, aplicación, `sid`) durante un plazo configurable, visible solo para quien la administra (portal «Bajas y rastro» o scope de máquina `users.trail`) y con cada consulta auditada; retención por incidente con motivo, exportación con fecha y huella SHA-256, `sid` en cada inicio de sesión, `origin` en `user.deleted` y «Eliminar mi cuenta» como petición a la aplicación. Todo apagado por defecto. Véase [Privacidad](PRIVACIDAD.md#borrado-con-rastro-conservado-ar-8).

## Administración y Portal Admin

- **Gestión de aplicaciones, usuarios, clientes, roles, audiencias y políticas de endpoint** sobre datos reales del servidor.
- **Accesos, bloqueos, auditoría legible, gestión de claves y notificaciones** desde el portal, sujetos a los permisos del usuario administrador.
- **Catálogo automático de capacidades y contratos** para detectar relaciones entre endpoints del servidor y pantallas; véase [capabilities.json](capabilities.json) y sus validadores.
- **Rewrap de claves con step-up**, visor de auditoría y herramientas de navegación del portal para las áreas administrativas y de autoservicio. El detalle operativo del rewrap está en [Operación](OPERATIONS.md).
- **Importación y exportación de configuración de aplicaciones** con vista previa, transacción, step-up y secretos separados. Desde P2.26 lleva la política MFA por ámbito y rol y los métodos de inicio, y avisa de las cuentas que se quedarían sin entrar. El alcance y los límites están en [Transferencia de configuración](TRANSFERENCIA_CONFIGURACION.md).

## Operación, seguridad y calidad

- **PostgreSQL y estado compartido** para los componentes distribuidos que necesitan coordinar sesiones, límites y tareas persistentes.
- **Métricas, alertas, auditoría append-only, rotación de claves y retención** según [Operación](OPERATIONS.md).
- **Registro de rechazos (403/429)** en el log y en la métrica `auth.security.refusals`, sin datos personales; qué se registra y dónde, en el [inventario de registros](security/INVENTARIO_DE_REGISTROS.md).
- **Auditoría hacia un colector externo (SIEM) por HTTP**, opcional: entrega al menos una vez con cursor, reintentos y métricas. Véase [Auditoría externa](AUDITORIA_EXTERNA.md).
- **Copias cifradas y restauración verificada en staging.** El ensayo previo midió restauración aislada, pero el tiempo extremo a extremo hasta healthy sigue pendiente.
- **Despliegue del servidor y del portal** mediante el flujo automatizado del monorepo, con configuración de staging bajo deploy/.
- **Gates de CI y análisis automatizado:** pruebas unitarias/integración, navegador, PostgreSQL, imagen, E2E, cobertura mínima de 90 % de líneas y ramas, análisis estático, detección de secretos, vulnerabilidades y SBOM. Los checks de main y los límites de evidencia se mantienen en la [hoja de ruta](HOJA_DE_RUTA.md).
- **Ejecución local de la suite oficial OpenID**, con advertencias, omisiones y revisión manual; no se presenta como certificación.
- **Estabilización del E2E de login del portal.** El caso intermitente identificado en el corte de octubre se corrigió; el E2E sigue siendo un gate de CI.

## SDK Java

Existen el SDK Java moderno y el módulo Java 8 para consumidores que necesitan esa compatibilidad. La existencia del código no cierra la validación desde un consumidor independiente, la versión candidata ni la publicación; esos pasos continúan pendientes en la hoja de ruta.

## Documentos de cierre y evidencias

Las guías funcionales de cada sección son la documentación de referencia para usuarios técnicos y mantenedores. Los informes fechados de [history](history/README.md), el [dossier de seguridad](security/ACCEPTANCE_DOSSIER_2026-10-22.md), los [ADR](adr/) y los checks de CI conservan el contexto y la evidencia de implementación. No se resumen aquí resultados históricos como si fueran mediciones actuales.
