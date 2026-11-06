# Changelog

Cada versión publicada queda marcada con el tag `vX.Y.Z`; sus imágenes se construyen desde ese tag.
El proceso está en [docs/RELEASES.md](docs/RELEASES.md).

## 0.1.0 — sin publicar

Primera versión numerada. Se publicará cuando el proyecto esté más pulido; de momento recoge:

- Seed de OpenClaw MCP: el cliente confidencial dedicado `consbonela-gestion-mcp-rs` introspecciona el recurso y el cliente del login web `consbonela-gestion` conserva una sola audiencia.
- Entrar solo con passkey, sin contraseña ni segundo factor (apagado por defecto: `IDENTITY_PASSKEYS_PASSWORDLESS`; ver `docs/WEBAUTHN.md`). Pantalla de login con el botón «Entrar con passkey». Portal: las sesiones cerradas del mismo navegador salen en una sola fila.
- Más margen en la cobertura de ramas: pruebas de las guardas de los avisos por correo y de la validación de `id_token_hint`.
- Persistencia en PostgreSQL 18 (esquema canónico `db/schema.sql`).
- Sesiones OP y concesiones persistidas, revocación unificada, listado y cierre desde la API y el portal, y Back-Channel Logout mediante outbox.
- Perfil OpenID Connect probado con la suite oficial y con RPs y resource servers independientes.
- Notificaciones de identidad, verificación de correo y recuperación de contraseña y de factores.
- CI más corto: Verify ya no se repite al fusionar en `main` (corre en cada PR y cada noche), los PR que solo cambian documentación se saltan los jobs de prueba, Image solo construye si cambia algo que entra en la imagen (Dockerfile, pom, package, deploy), y el borrador de release pasa a su propio workflow `release-draft.yml`.
- Despliegue en el VPS ordenado: tres proyectos Docker independientes (`infra-db`, `auth-server`, `gestion`), un único script por servicio (`desplegar-auth.sh`, con cerrojo, portal por commit, comprobación final y vuelta atrás completa), lanzable desde el servidor, el PC o un workflow manual, y tabla «qué se despliega y cómo» en `docs/OPERATIONS.md`.
- Ajustes de sesión (duración máxima e inactividad) en tres niveles, con precedencia cliente, aplicación y global, y un nivel orientativo L1 a L3 con los cambios para subirlo. `/authorize` los aplica por cliente (login nuevo si se supera la duración máxima o la inactividad), dentro de los techos del servidor.
- Portal: el historial de accesos de cada usuario y los avisos de cierre de sesión a las aplicaciones usan datos reales (se elimina el aviso «Datos simulados»). Login: pantalla «Sesión cerrada», confirmación de cierre con el estilo del login y selector de cuentas recordadas (solo nombres, hasta 5) al estilo Google.
- Sesión: los techos del servidor ya no limitan lo que se configura en el panel; la sesión de un usuario ya autenticado dura hasta 30 días de inactividad HTTP y el límite real lo ponen cliente, aplicación y global (cada cambio queda en la auditoría como `UPDATE_SESSION_SECURITY`).
- Portal: Apps pasa a una tabla con búsqueda y filtro, con crear y editar en otra vista; los clientes y los usuarios de una aplicación se editan también en su propia vista, con pestañas del mismo estilo que Usuarios; el cliente gana la pestaña «Seguridad» (tokens, sesión SSO y nivel de seguridad).
- Portal: la Auditoría muestra acciones y detalles legibles, oculta «Sobre» cuando no hay objeto y filtra por varios tipos, acciones, usuarios y aplicaciones a la vez; Mi perfil pagina sesiones y accesos de 5 en 5.
- Aviso por correo al entrar desde un navegador nuevo y reposición del TOTP perdido con aprobación de dos superadministradores (ver [docs/TOTP.md](docs/TOTP.md)).
- Segundo factor con app autenticadora (TOTP, RFC 6238): alta con QR, código de 6 dígitos en el login, un código por paso de tiempo y baja con MFA reciente. Las contraseñas nuevas se comprueban contra filtraciones públicas (Have I Been Pwned, solo sale el prefijo del hash; `IDENTITY_PASSWORD_BREACH_CHECK=off` lo desactiva). Ver [docs/TOTP.md](docs/TOTP.md).
- Exportar e importar configuración (superadmin): el portal descarga un JSON con apps, roles, audiencias, endpoints y clientes (sin secretos, usuarios ni claves) y lo importa con una vista previa que no escribe nada; al aplicar solo crea y actualiza, nunca borra, y pasa por la misma validación y auditoría (`IMPORT_CONFIG`) que los cambios manuales. Ver [docs/OPERATIONS.md](docs/OPERATIONS.md).
- Portal: la tabla de Aplicaciones recupera el ancho de su tarjeta y las cabeceras alineadas (la fila heredaba estilos de tarjeta), y crear o editar una aplicación muestra las migas de pan.
- Portal: Audiencias en tabla paginada (a partir de 15) con diálogos para crear y editar, y una vista por audiencia con su tabla de endpoint policies; Seguridad separa sus formularios y calcula el nivel L1 a L3 en vivo con los valores escritos (antes solo reflejaba lo guardado) y valida los límites; Mi perfil se rediseña (Resumen y Correo) y para quien no es administrador oculta el UUID y los roles y muestra solo los navegadores abiertos y los últimos cerrados, con los accesos agrupados por aplicación. El rol `user` aparece como implícito en GLOBAL.
- Passkeys (WebAuthn) como factor y autenticación reciente para operaciones privilegiadas, ligada al usuario, al cliente y a la sesión.
- Verificación en cada pull request: tests, cobertura, SpotBugs, base de datos, navegador y la suite e2e de auth-e2e.
- SDK para Java 8 (`libs/auth-rs-lib-java8`, Spring 5 / `javax.servlet`) como alternativa al SDK moderno; Spring queda como dependencia `provided` y Verify audita con OSV las dependencias que realmente distribuye (job `sdk-java8`, JDK 8 y 25).
- CI: las pruebas de navegador se dividen en jobs paralelos (`browser-flows`, `browser-passkeys`, `browser-cluster`, `browser-mail`) tras un job `browser` que mantiene el check obligatorio; solo `browser-cluster` usa los runners `auth-server-cluster` y el resto de jobs pide `auth-server-standard`.
- Monorepo: se eliminan las carpetas `.github` y `.node-version` heredadas de los repositorios independientes (`apps/portal-admin`, `libs/auth-rs-lib`, `tests/e2e`); GitHub solo ejecuta los workflows de la raíz.
- CI: el borrador de release se prepara en el job `release-draft` de Verify (se elimina `prepare-release.yml`); Dependabot agrupa Maven, Docker y GitHub Actions y los parches y menores se fusionan solos (`dependabot-auto-merge.yml`).
- Staging de referencia: las imágenes se construyen en el host desde el tag (`auth-staging/<servicio>:<commit>`); se eliminan `deploy/test/versions.yml`, `compose.mariadb.yml` y `versions.sh`, restos de auth-e2e y MariaDB.
- CI: Image solo comprueba que las imágenes se construyen (PR y release) y deja de publicar en GHCR.
- CI: se elimina el workflow reutilizable `e2e.yml` que Image lanzaba en cada PR; repetía `verify_browser.sh`, que ya cubre el job `browser` de Verify.
- Documentación: índice único en `docs/README.md` y del histórico en `docs/history/README.md`; el README deja de acumular párrafos de avance y enlaza a la hoja de ruta.
- Privacidad y perfil: el navegador de cada sesión se muestra con nombre real («Chrome en Windows»); los accesos guardan IP y navegador durante 180 días (solo la ve un superadmin y cada consulta queda en la auditoría; después se borran y quedan solo los hashes); datos personales opcionales y foto de perfil (máx. 40 KiB); descarga de mis datos y eliminación de la cuenta con anonimización. Ver `docs/PRIVACIDAD.md`.
- Portal: la Auditoría ya no consulta al entrar sino al pulsar «Buscar» (así no se registra una consulta por cada visita) y admite rangos relativos (minutos, horas, días, semanas) y absolutos con fecha y hora de inicio y fin.
- Grupos de usuarios: pertenencia a varios grupos, roles de aplicación heredados, administrador por grupo y atributos de grupo en el claim `urn:construk:auth:groups:v1` (scope `attributes`). Los roles GLOBAL no se heredan. Ver `docs/GRUPOS.md`.
- Atributos personalizados por aplicación y usuario (hasta 20 por aplicación; solo los fijan los administradores; claim `urn:construk:auth:attributes:v1` en los tokens JWT con el scope `attributes`) e invitación por registro (enlace de un solo uso de 7 días, correo verificado al aceptar, nunca con roles globales). Ver `docs/ATRIBUTOS_E_INVITACIONES.md`.
- Claims: `locale`, `zoneinfo` (scope `profile`) y `phone_number` (scope nuevo `phone`) desde el perfil, con consentimiento; los tokens opacos llevan también los atributos personalizados de la aplicación, igual que los JWT.
- Seguridad: acceso inusual (navegador y dirección IP nunca vistos para esa persona) pide un segundo factor aunque la política no lo exija (TOTP si lo tiene, si no código por correo); se audita como `RISK_STEP_UP` y se desactiva con `IDENTITY_RISK_STEP_UP=false`.
- Intercambio de tokens (RFC 8693, `docs/TOKEN_EXCHANGE.md`): un cliente confidencial con el grant activado cambia su token de acceso por otro con los mismos o menos scopes, hacia otra audiencia suya y sin vivir más; sigue en la misma concesión (revocar la sesión lo invalida) y no emite refresh ni ID token.
