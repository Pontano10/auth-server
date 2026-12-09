# Transferencia de configuración

Auth Server permite exportar e importar la configuración de aplicaciones desde Portal Admin. El formato es JSON versionado. La transferencia facilita reproducir configuración entre entornos; no copia datos de usuarios, secretos de cliente, claves privadas de firma, tokens ni sesiones. Puede incluir el clientJwks configurado para autenticación de clientes.

## Permisos y pantalla

La pantalla está integrada en la sección Apps del portal. Los endpoints del servidor requieren el rol de superadministrador global. Aplicar una importación requiere además step-up privilegiado con la operación CONFIG_IMPORT.

El portal permite descargar el JSON, seleccionar un fichero, revisar una vista previa, volver a validarla, aplicar cambios o cancelar. Los secretos de nuevos clientes confidenciales se introducen aparte como campos de contraseña y no se añaden al fichero.

## API

- GET /admin/superadmin/config/export descarga la configuración de todas las aplicaciones.
- GET /admin/superadmin/config/export?app=CODIGO descarga una sola aplicación.
- POST /admin/superadmin/config/import?aplicar=false valida y presenta el plan. false es el valor predeterminado.
- POST /admin/superadmin/config/import?aplicar=true aplica el plan; exige step-up.

La importación recibe un objeto con documento y, opcionalmente, secretos. El mapa secretos se indexa por client_id y se usa al crear clientes confidenciales nuevos.

## Formato y contenido

El formato actual es la versión 1 e incluye la fecha de generación y una lista de aplicaciones. Por aplicación se exportan:

- código, nombre, descripción y formato de access token;
- roles;
- audiencias y sus políticas de endpoint (método, ruta, descripción, habilitación y roles requeridos);
- atributos personalizados (`attributes`): clave, nombre, tipo, valor por defecto y valores por cliente (`clients`: `client_id → valor`); nunca los valores de usuario. Al importar se crean los que faltan y se actualizan nombre, valor por defecto y valores por cliente distintos; el tipo de un atributo existente no puede cambiar y nada se borra;
- registro abierto (`selfRegistration`, P2.13): activado, rol por defecto (por nombre, debe estar en los roles de la aplicación), versión y dirección de los términos. Solo viaja si la aplicación lo ha configurado alguna vez; ausente = no se toca. **Importar `enabled: true` abre el alta pública en el entorno de destino**: la vista previa lo muestra como acción `REGISTRO_ABIERTO`; revísela antes de aplicar. Un rol por defecto inexistente invalida la vista previa;
- webhook de eventos de usuario (`webhook`, P2.18): activado, URL y, desde P2.27, `roleEvents` (avisar también de cambios de roles; si un documento antiguo no lo trae, se conserva el valor actual), **nunca el secreto**. La URL viaja tal cual: no pongas tokens ni credenciales en su query (las credenciales en la URL se rechazan al configurarla; un token en la query saldría en el documento), firma con `X-Auth-Signature`. Solo viaja si la aplicación lo ha configurado; ausente = no se toca. La URL debe estar permitida por el operador del destino. Si en el destino aún no hay secreto, se importa **apagado** (acción `WEBHOOK`) y se activa desde el portal, que muestra el primer secreto una vez;
- clientes y su configuración: tipo/confidencialidad, PKCE, TTL, MFA, URI de redirección y logout, scopes, grant types, formato de token, autenticación de cliente, JWKS, tipo/sector de subject, algoritmo de firma, claims permitidas, audiencias asignadas y, en los clientes confidenciales, la marca de cliente propio (`firstParty`, P2.18: sin pantalla de consentimiento). Ausente = no se toca; marcar como propio un cliente público invalida la vista previa y el error nombra el cliente. La aplicación de administración (`GLOBAL`) no admite `webhook` ni `selfRegistration`: un documento que los traiga se rechaza diciendo qué quitar. Cambiarla aparece como acción `CLIENTE_PROPIO`. El modo multigrupo (`groupMode`: `SWITCH` o `CHOOSE`, P2.22) viaja igual: ausente = sin cambios (la exportación lo omite si es «Todos los grupos»); cambiarlo aparece como `CLIENTE_MULTIGRUPO`. La exigencia de DPoP (`dpopBoundAccessTokens: true`) viaja igual; la exportación la omite si está apagada y cambiarla aparece como `CLIENTE_DPOP`. PAR obligatorio (`requirePushedAuthorizationRequests: true`, ASVS 10.4.13) viaja del mismo modo, con la acción `CLIENTE_PAR`. La copia completa lleva además las excepciones del correo como segundo paso (`emailMfa`, mismo formato que `emailLogin`, acción `CORREO_SEGUNDO_FACTOR`; ver [EMAIL_LOGIN.md](EMAIL_LOGIN.md#el-código-por-correo-como-segundo-paso)).

La exportación ordena los elementos para producir documentos comparables y excluye explícitamente secretos y hashes de secretos, usuarios, claves privadas de firma, tokens y sesiones. El campo clientJwks forma parte de la configuración del cliente y puede contener claves públicas. El servidor limita la importación a 200 aplicaciones por documento.

## Política MFA y métodos de inicio (P2.26)

Sin cambiar la versión 1, el documento lleva lo que **cada ámbito fija por sí mismo** (no los valores efectivos, para conservar la herencia):

- `mfaPolicy` en la raíz (global, solo en la copia completa), en cada aplicación y en cada cliente, con el mismo cuerpo que la [vista de MFA](MFA.md): `{requireMfa, methods, minLevel, factors}`. Un valor `null` o un método ausente hereda.
- `mfaRoles` en la raíz (solo en la copia completa): `{"superadmin": {...}, "admin": {...}, "app-admin": {...}}` con `requireMfa`, `minLevel` y `factors`. Un rol desconocido invalida el documento.
- `loginMethods` en la raíz, en cada aplicación y en cada cliente, con el cuerpo de [métodos de inicio](METODOS_DE_INICIO.md): `{methods, defaultMethod}`.

Reglas de importación:

- **Ausente = no se toca.** Los documentos anteriores a P2.26 siguen importándose igual. Un objeto vacío `{}` en una aplicación o un cliente **restaura la herencia**.
- Se aplican con los mismos servicios que las vistas (validación, combinaciones imposibles en clientes hijos, cliente del portal siempre con contraseña o passkey) y quedan auditados (`MFA_POLICY_SET`, `MFA_ROLE_POLICY_SET`, `LOGIN_METHODS_SET`…). La vista previa los muestra como `MFA` y `METODOS_INICIO` con la clave `global`, `role:<rol>`, `app:<código>` o `client:<client_id>`. Reimportar el mismo documento no escribe nada.
- Orden: global y roles, después cada aplicación y luego sus clientes. Cuando el documento trae `mfaPolicy` de un cliente, sus campos antiguos `requireMfa`/`mfaMethod` no deciden nada (se conservan los del destino). Las listas antiguas `emailLogin`/`emailMfa` siguen viajando por compatibilidad y, si nombran un ámbito, deciden allí el código por correo.
- **Proveedores externos:** un método `IDP:<slug>` activado (o elegido por defecto) cuyo proveedor no existe en el destino invalida la vista previa y dice cuál falta; hay que crearlo antes en «Proveedores» (los proveedores y sus secretos no viajan). Si el documento solo lo apaga, se ignora.
- **Cuentas que se quedarían sin entrar:** si el documento toca el MFA (también con los campos antiguos), toda la importación se mide como un cambio en la vista de MFA (salvo que cada ajuste de MFA del documento sea igual al que ya hay: entonces no se mide y la vista previa no trae `mfa`). Los métodos de inicio (`loginMethods`, `emailLogin`) no se miden, igual que en su vista; los clientes que crea la propia importación tampoco entran en el recuento. La vista previa devuelve `mfa` (`afectadas`, `yaBloqueadas`, `incluyeTuCuenta`, `teDejaFuera`, `dejaSinSuperadmin`, `cuentasRevisadas`, hasta 50 nombres de usuario en `cuentas`, nunca correos, y `huella` del conjunto exacto). Aplicar exige `?aceptarAfectadas=N` con N ≥ afectadas; si no, responde **409** `mfa_policy_affects_accounts` con ese mismo resumen y no importa nada. Con `&huellaAfectadas=<huella>` (lo envía el portal) también se rechaza, con `mfa_policy_affected_changed`, una importación cuyas cuentas afectadas ya no son las revisadas aunque sean las mismas en número. Una importación que te deje fuera del portal o deje fuera a todos los superadministradores se rechaza siempre. El portal enseña la lista y pide marcar «Importar igualmente».
- Una exportación de una sola aplicación no lleva ni modifica el global ni los roles. Un cliente que pertenece a otra aplicación invalida la operación completa.

## Perfiles de sesión

Estado al 28-11-2026: esta sección está integrada en `main` `a4f9605` ([PR #227](https://github.com/construk/auth-server/pull/227)); este chat no la ha desplegado. Los documentos anteriores siguen siendo compatibles.

Sin cambiar la versión 1, `sessionSecurity` lleva los cinco valores propios de sesión en la raíz (global, **solo en una exportación completa**), en cada aplicación y en cada cliente. Tiene el mismo formato que el PUT de [seguridad de sesión](SESSION_SECURITY.md): `{maxSeconds, idleSeconds, appMaxSeconds, appIdleSeconds, accessSeconds}` o `{profile: "HIGH_SECURITY"}` (también `BALANCED`, `REMEMBER_ME`, `MOBILE_APP`). La exportación escribe los valores, con `null` para heredar y `0` para seguir el inicio único; no sustituye la herencia por duraciones efectivas del origen. Si no existe fila global se exportan los valores por defecto de Equilibrado.

En cada cliente viaja además `tokenLifetimesInherited`: `true` usa los perfiles y hace que los TTL antiguos del documento no rijan los tokens; `false` conserva por separado `accessTokenTtl`, `idTokenTtl` y `refreshTokenTtl`, con el refresco sin inactividad como antes. La vista previa presenta los cambios de estos ajustes como `SESION` (`global`, `app:<código>`, `client:<client_id>`), validados y auditados con `UPDATE_SESSION_SECURITY` al aplicarlos. Reimportar los mismos ajustes no genera escrituras de sesión.

`sessionSecurity` ausente o `null` conserva los ajustes propios del destino. Un objeto `{}` en aplicación o cliente **restaura la herencia** de los cinco valores; en global es inválido porque necesita duración máxima e inactividad. El modo del cliente solo cambia si llega `tokenLifetimesInherited`, o si un documento antiguo actualiza sus TTL: los documentos anteriores siguen teniendo su semántica de duraciones personalizadas. Cambiar ajustes globales puede afectar a las aplicaciones que heredan de ellos; revísese la acción global antes de aplicar. Una exportación de una sola aplicación no transporta ni modifica el global.

El global se importa primero, después la aplicación y luego sus clientes. Un perfil desconocido, duraciones incoherentes o un `client_id` perteneciente a otra aplicación invalidan la operación completa, también si ya se habían procesado otras partes. La vista previa no persiste ajustes ni cambia el modo de los clientes.

## Semántica de importación

La vista previa ejecuta la misma validación y los mismos servicios administrativos que la aplicación real dentro de una transacción que se revierte al terminar. Devuelve si el plan es válido y acciones CREAR, ACTUALIZAR o SIN_CAMBIOS; las aplicaciones se procesan, y sus acciones se listan, en orden de código y no en el del documento. Un error de validación se informa sin persistir el plan.

Al aplicar, las operaciones se realizan dentro de una transacción; un error impide confirmar parcialmente la importación. Las operaciones pasan por los servicios administrativos para reutilizar su validación y auditoría.

La importación crea o actualiza aplicaciones, roles, audiencias, políticas de endpoint y clientes. No elimina entidades de configuración ausentes del documento: por ejemplo, un rol que ya existe y no aparece en el fichero se conserva. Las propiedades y listas de un cliente actualizado se ajustan a los valores importados; la asignación de audiencias del cliente se sincroniza con la lista del documento. Revise la vista previa antes de aplicar, porque ese ajuste puede retirar una asignación existente aunque no borre la audiencia ni el cliente.

**Ausente o `null` nunca apaga nada.** En `dpopBoundAccessTokens`, `requirePushedAuthorizationRequests` y `groupMode` un valor ausente o `null` deja el cliente como está; solo `false` (o `ALL` en `groupMode`) escrito expresamente apaga DPoP, PAR o el multigrupo. Como la exportación omite lo apagado, reimportar la copia de un origen sin DPoP en un destino que lo exige **no** lo quita: la importación nunca rebaja una protección por omisión. Para apagarla desde un documento, escriba el valor.

Los secretos no viajan en la exportación. Para crear un nuevo cliente confidencial que usa client secret, hay que proporcionar el secreto al importar. Un cliente existente conserva su secreto actual aunque el documento no lo contenga; importar no permite leerlo ni reemplazarlo. Los clientes que usan otros métodos de autenticación conservan la configuración de claves públicas/JWKS según el documento.

## Procedimiento seguro

1. Exportar desde el entorno de origen y proteger el fichero como configuración sensible: contiene URIs, scopes, client IDs, claims y políticas.
2. Revisar y versionar el JSON en el mecanismo aprobado, sin añadir secretos.
3. En el entorno de destino, cargar el fichero y revisar cada creación y actualización de la vista previa.
4. Aportar por el formulario los secretos únicamente para clientes confidenciales nuevos que los requieran.
5. Aplicar con una cuenta de superadministrador y completar el step-up.
6. Volver a exportar o consultar las aplicaciones afectadas y comprobar la configuración resultante. Revisar las asignaciones de audiencia y probar los flujos de cliente en ese entorno.

No usar este mecanismo como respaldo de usuarios, secretos, claves privadas o sesiones. La restauración de esos datos pertenece al procedimiento de [operación y recuperación](OPERATIONS.md).

## Errores y límites

El formato no soportado, aplicaciones duplicadas, códigos/nombres ausentes, documento vacío o de más de 200 aplicaciones, referencias a audiencias desconocidas y clientes incompatibles producen error. La vista previa muestra el motivo para corregir el fichero antes de aplicar. Los conflictos de client_id que pertenezca a otra aplicación deben resolverse manualmente; no se reasigna silenciosamente un cliente.

La importación no ofrece borrado ni reconciliación destructiva de entidades. Como se indica arriba, actualizar un cliente sí reemplaza las listas que definen su configuración y sincroniza sus audiencias; por ello el plan debe revisarse cuidadosamente.

## Implementación y pruebas de referencia

- Servidor: AdminConfigTransferController, ConfigTransferService y los DTO de ConfigDocument.
- Portal: ConfigTransferComponent y AdminApiService.
- Pruebas de servidor: ConfigTransferApiTest cubre ausencia de secretos en exportación, reimportación sin cambios, dry-run sin persistencia, creación con secretos, actualización sin borrar entidades, actualización por tipo, valores por defecto, exportación global/por aplicación, límites y documentos inválidos.
- Pruebas de portal: config-transfer.component.spec.ts cubre aplicar tras vista previa, secreto requerido para un cliente nuevo y rechazo de ficheros no válidos.

La documentación explica el comportamiento implementado; los resultados de una ejecución concreta deben consultarse en CI o en la evidencia del entorno correspondiente.

## Documentos de aplicaciones consumidoras

`config/apps/marketplace.json` es el documento oficial de la aplicación `MARKETPLACE` de STARGOLD: cliente confidencial `marketplace-bff` con PKCE, audiencia `marketplace-api`, roles `user`, `platform-admin` y `platform-support`, y marca. Se importa desde el portal o con `POST /admin/superadmin/config/import`, aportando el secreto del cliente en `secretos`. `ConfigTransferApiTest` lo importa en cada ejecución para que siga siendo válido cuando cambie el formato.

Trae las URI de **desarrollo** (`http://localhost:4200`); en otro entorno se ajustan tras importar. No incluye la URI de Back-Channel Logout (depende de los destinos autorizados por el operador, ver [BACKCHANNEL_LOGOUT.md](BACKCHANNEL_LOGOUT.md)), ni usuarios. Sí marca `marketplace-bff` como cliente propio (`firstParty: true`). Para desarrollo, [deploy/dev](../deploy/dev/README.md) lo siembra con usuarios de prueba.

`config/apps/residencia.json` es el documento oficial de la aplicación `RESIDENCIA` (Residencia Gestión, El Buifarán) y sustituye a su alta con SQL a mano (`alta-auth-server.mjs` y `marca-auth-server.sql` de ese repositorio). Trae el rol `usuario`, la audiencia `RESIDENCIA`, la audiencia de máquina `auth-server-machine:RESIDENCIA`, la marca con su logo y tres clientes confidenciales: `residencia-gestion` (desarrollo local, `http://localhost:4200`), `residencia-gestion-vps` (`https://residencia.construk.es`, con Back-Channel Logout) y `residencia-gestion-maquina` (solo `client_credentials`, scopes `users.read users.block users.sessions.revoke users.recovery users.invite`, sin DPoP: altas y bajas desde la aplicación, ver [ADMINISTRACION_POR_MAQUINAS.md](ADMINISTRACION_POR_MAQUINAS.md)). Los dos clientes web exigen PKCE (el backend de Residencia ya lo envía siempre) y heredan el formato de token de la aplicación, como los creó el SQL. `ConfigTransferApiTest` lo importa en cada ejecución y comprueba que el cliente de máquina obtiene token solo con sus scopes.

`config/apps/aforia.json` es el documento oficial de la aplicación `AFORIA` (socios, entradas y control de acceso para entidades) y sustituye a su alta adelantada con SQL. Trae los roles de gestión (`ADMINISTRADOR`, `GESTION`, `TESORERIA`, `TAQUILLA`, `PUERTA`, `SEGURIDAD`, `CONSULTA`, `PLATAFORMA`), `CUMPLIMIENTO` (protección de datos y auditoría sin poder de gestión, AF-10) y `PUBLICO`, la audiencia `AFORIA`, la audiencia de máquina `auth-server-machine:AFORIA`, la marca con su logo y dos clientes confidenciales: `aforia-bff` (PKCE, `openid profile email`, token de acceso JWT con audiencia `AFORIA`, cliente propio, redirecciones de `http://localhost:4200` y de `https://aforia.construk.es`, sin Back-Channel Logout todavía) y `aforia-maquina` (solo `client_credentials`; scopes `users.read users.roles users.invite users.block users.sessions.revoke users.recovery`; sin DPoP). **Activa el registro abierto** con el rol por defecto `PUBLICO`, que no da permisos de gestión ([REGISTRO_ABIERTO.md](REGISTRO_ABIERTO.md)): la vista previa lo muestra como `REGISTRO_ABIERTO`. Donde la aplicación ya existe (el VPS de pruebas) crea lo que falta y no toca el secreto de `aforia-bff`; el de `aforia-maquina` se aporta en el formulario y se entrega a AFORIA por un canal seguro. Decisiones en DA-44; necesidades de AFORIA en [su registro](plan/entradas/aforia.md).

`config/apps/custodia.json` es el documento oficial de la aplicación `CUSTODIA` (custodia, gestión documental de construk; su duda Q-11). Trae la audiencia `CUSTODIA`, sin roles, formato de token **JWT** (custodia valida en local y no admite tokens opacos) y cinco clientes confidenciales: `custodia-admin` (administración con `AdministracionService`), `custodia-humo-a` y `custodia-humo-b` (prueba de humo del despliegue), `custodia-residencia` (Residencia; uno por aplicación consumidora) —los cuatro solo `client_credentials`, scope `custodia`, audiencia `CUSTODIA`, sin DPoP— y `custodia-consola` (consola web: `authorization_code` con PKCE y `openid profile`, más `client_credentials` con `custodia`; redirección `https://custodia.construk.es/consola/login/oauth2/code/consola`, cierre a `https://custodia.construk.es/consola/`, cliente propio). El token de máquina lleva `typ` `at+jwt`, `aud` `CUSTODIA`, `scope` `custodia` y el `client_id` como `sub`. `ConfigTransferApiTest` lo importa en cada ejecución. En el VPS de pruebas se dio de alta el 03-12-2026 con SQL equivalente (copia previa de `auth` en `~/copias/`), como AFORIA; los secretos están en `~/custodia/despliegue/vps/.env` y, el de Residencia, en el `.env` de Residencia. Una aplicación nueva que use custodia necesita su propio cliente aquí, igual que `custodia-residencia`.

En un servidor donde la aplicación `RESIDENCIA` ya existe (el VPS de pruebas), importar su documento **crea** lo que falta (la audiencia de máquina y `residencia-gestion-maquina`, cuyo secreto se aporta en el formulario y se entrega a Residencia por un canal seguro) y **ajusta** los clientes existentes a lo que dice el documento sin tocar su secreto: revise la vista previa antes de aplicar. El Back-Channel Logout solo se acepta si su destino está autorizado por el operador (ya lo está en el VPS). No marca los clientes como propios (`firstParty`): la pantalla de consentimiento sigue como esté.

