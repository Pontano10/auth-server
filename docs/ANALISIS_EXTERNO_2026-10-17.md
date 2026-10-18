# Análisis externo de auth-server, auth-rs-lib y portal-admin

Fecha: 17-10-2026. Revisión de solo lectura sobre el árbol de trabajo (sin commitear) de auth-server, rama `ci/verify` de auth-rs-lib y `ci/self-hosted` de portal-admin.

## Verificaciones ejecutadas

- Suite completa de auth-server sobre una copia aislada: **526 tests, 0 fallos, cobertura 90/90 cumplida, BUILD SUCCESS**. No se ejecutaron MariaDB, Chromium ni la suite oficial OIDC.
- `portal-admin/scripts/check-contract.mjs` contra auth-server: **78 endpoints coinciden** (el README dice 65) y 4 contratos de sesión correctos.
- Prueba aislada de `UriComponentsBuilder` (Spring 7.0.9): confirma el fallo del `+` en las continuaciones.
- Medición de Argon2 con los parámetros del servidor (64 MiB, t=3, p=1): **~119 ms por verificación (~8/s por núcleo)** y 64 MB por verificación.

## Veredicto

El diseño de protocolo va bien encaminado: ADR coherentes, revocación por épocas, rotación de refresh con detección de reuso, revocación al reutilizar códigos, outbox transaccional, back-channel logout con defensa SSRF, recuperación sin enumeración, doble aprobación de factores y suite oficial OIDC local sin fallos. Los riesgos principales están en el proceso (nada versionado), la operación (rendimiento/disponibilidad) y algunas fugas de privilegio en la API administrativa.

## 1. Proceso y repositorio

| # | Hallazgo | Severidad |
| --- | --- | --- |
| P1 | Toda la refactorización de auth-server está sin commitear: último commit 18-02-2026 (remoto GitLab antiguo, rdpost). 208 ficheros en stage, 131 modificados, 150 sin seguimiento (ADR, servicios, tests). Las 17 tareas "completadas" no tienen puntos de restauración ni revisión. | Crítica |
| P2 | El historial git de auth-server contiene una contraseña literal (11 caracteres) en `src/main/resources/filtered/application-aws.yml` (commits `78cbe08`, `1dfd284` y otros). Gitleaks no la detectó. Rotarla e importar a GitHub sin ese historial. | Alta |
| P3 | `db/script.sql` (volcado con datos privados) permanece en el directorio del proyecto (ignorado por Git). | Media |
| P4 | El plan asume "preproducción, sin migraciones", pero el historial muestra despliegues en AWS, migraciones de diciembre y el cliente `datisa-loader`. Si hay datos reales, falta plan de migración. | Pregunta abierta |
| P5 | Documentación dispersa (~40 documentos fechados, 50 JSON de evidencia, README como changelog). README del portal desfasado ("no hay Git", Dependabot mensual sin fusionar, 65 endpoints). | Baja |
| P6 | Sin proceso de publicación: versiones `0.0.0`/`1.0.0`, sin tags; auth-rs-lib no publicada; empaquetado del portal en auth-server indefinido tras borrar Dockerfile y CI. | Media |
| P7 | CI de auth-rs-lib y portal en runners self-hosted con disparador `pull_request` (riesgo si los repos son públicos) y auto-merge de Dependabot para minor/patch (cadena de suministro). | Media |

## 2. auth-server

### Alta

- **A1. Argon2 (64 MiB, t=3) para secretos de cliente** (`SecurityConfig.passwordEncoder`, `ClientAuthUtils`, `ClientAuthenticationProvider`). Coste en `/token`, `/introspect`, `/revoke`. En `/audiences/**` y `/provision/**` **no hay rate limit** (`AuthenticationRateLimitFilter` no los cubre): con un `client_id` confidencial conocido (p. ej. `datisa-loader`) se agotan CPU y memoria sin autenticarse. Además choca con ADR 0003 (introspección por petición sin caché): el OP sería el cuello de botella. Usar hash rápido (HMAC/SHA-256) para secretos generados por el servidor.
- **A2. Rate limit por IP global detrás de proxy**: con `forward-headers-strategy: none`, toda petición llega con la IP del proxy → 20 logins/min para todos. Si se llenan los 10.000 buckets se rechaza a cualquier cliente nuevo (DoS barato con IPv6). OPERATIONS.md recomienda mantener `none`, lo que lo agrava.

### Media

- **M1. Login roto si `state`/`nonce`/`redirect_uri` contienen `+`**: `AuthorizeRequests.uri` no codifica `+`; Tomcat lo decodifica como espacio y `AuthController` rechaza la continuación con `invalid_request` tras login/MFA/consentimiento. Reproducido.
- **M2. MFA por transacción**: `needMfa = isMfaRequired && !ctx.isMfaOk()`; el SSO no reutiliza la evidencia MFA de la sesión. `prompt=none` siempre falla para usuarios con MFA; cada recarga del portal repite MFA y envía un OTP nuevo. Los tests lo validan como comportamiento esperado; los e2e del portal no usan usuarios con MFA.
- **M3. Bloqueo por (usuario, aplicación)** (`AccountSecurityService`): multiplica intentos por número de apps; permite bloquear a cualquier usuario (DoS) y llenar de avisos el buzón de contacto; `LoginLockCheckFilter` revela existencia de la cuenta con `locked=pwd`. Timing distinto para cuentas deshabilitadas.
- **M4. Tarjeta de coordenadas débil por defecto**: 2 caracteres por celda (~1.296 combinaciones) con bloqueo temporal por app → fuerza bruta online viable en días si se conoce la contraseña.
- **M5. Admins de aplicación ven todo el directorio**: `/admin/users`, `/admin/users/page`, `/admin/users/{id}` permiten `ROLE_GLOBAL_admin` (correo, MFA, roles en todas las apps, bloqueos). El portal no lo usa para ellos → restringir a superadmin.
- **M6. Clientes con `app_id` nulo** editables y legibles por cualquier admin de aplicación (`AdminAppService.getClient/updateClient` omite el control si `app == null`).
- **M7. Aprovisionamiento**: un cliente de provisión puede renombrar y resetear la contraseña de identidades sin roles en otras apps (`ProvisioningService.findOrCreateUser/applyUserChanges`) → toma de cuentas no asignadas.
- **M8. No se puede activar MFA en usuarios existentes** (`IdentityFactorChanges.requireUnchanged` bloquea también subir el nivel). Solo vía cliente.
- **M9. Usuarios creados sin contraseña temporal quedan inutilizables**: contraseña aleatoria no comunicada; la recuperación exige correo verificado y verificar exige login.
- **M10. CSP `form-action` acoplada a `OIDC_ALLOWED_ORIGINS`**: cada RP debe estar en la configuración del servidor o Chromium bloquea la redirección tras el POST de login; registrar un cliente desde el portal no basta; apps nativas (esquema propio, loopback con puerto variable) no funcionan.
- **M11. Revocación global recorre todo el historial** (`findIdsForUser` de sesiones y familias sin filtrar) sin retención → crecimiento lineal y transacciones largas bajo bloqueo. `oidc_token.id_token` se guarda en cada fila y nunca se lee. `identity_notification` sin índice por `user_id`. Crecimiento sin límite de tokens, outbox y notificaciones (OPS-04 pendiente).
- **M12. `audit_log.details` es `tinytext` (255 bytes)**: con muchos roles/audiencias la operación administrativa falla (MariaDB estricto).
- **M13. Outbox secuencial**: un RP lento (hasta 45 s por envío) retrasa los OTP (caducan en 3 min). Solicitudes públicas de recuperación también ocupan la cola.
- **M14. Lock de usuario (escritura) en cada `/authorize` autenticado** y actualización de sesión OP: amplificación de escrituras.

### Baja

- B1. Secreto de cliente elegido libremente por el admin (sin fortaleza mínima); `/token` hace URL-decode de Basic y `/audiences` no (secretos con `+`/`%` se comportan distinto).
- B2. OTP MFA se envía a correos no verificados.
- B3. Inyección de texto vía parámetro `contact` en `login.html` (`login.js`).
- B4. UserInfo devuelve `aud`, `client_id`, `roles`, `authorities`; `name` = username.
- B5. Cada refresh revoca el access token anterior (401 espurios en peticiones en vuelo).
- B6. El refresh no revalida cambios de configuración del cliente (scopes/audiencia retirados).
- B7. `state`/`nonce` limitados a 128 caracteres (interoperabilidad).
- B8. Cambio de contraseña propio no cuenta fallos de la contraseña actual.
- B9. Máximo 10 transacciones de autorización por sesión durante 10 min.
- B10. `revokeSession` responde 403 vs 404 (inconsistente con OP sessions).
- B11. `deleteEndpointPolicy` sin `requireCanManageApp` (defensa en profundidad).
- B12. Contraseñas con caducidad forzada (180 días por defecto), contrario a NIST 800-63B.
- B13. Collations mezcladas en el esquema; columna `email_factor_enrolled` en `oidc_client`; índices duplicados en `oidc_password_history`; `username` insensible a mayúsculas y acentos en MariaDB (distinto de H2 en tests).
- B14. El mismo pepper (`AUTH_AUDIT_PEPPER`) sirve para auditoría, OTP y códigos de respaldo; rotarlo invalida credenciales pendientes. Sin versión de clave en `SecretEnvelope`.
- B15. Mensajes de `ResponseStatusException` no llegan al cliente (sin `include-message`).
- B16. Estilo de código inconsistente (nombres totalmente cualificados en línea, inyección mixta, métodos largos); tests "*CoverageTest" densos y orientados a cobertura; 283 avisos SpotBugs sin triar.

## 3. auth-rs-lib

- **L1 (Alta)**: un único fallo al refrescar políticas cachea la denegación total durante el TTL completo (5 min); `useLastKnownGoodOnError` nunca se aplica en modo dinámico (`EndpointPolicyClient.currentRules/fallbackRules`). Una caída breve del OP tumba la API consumidora 5 minutos; al arrancar con el OP caído, igual.
- **L2 (Media)**: `currentRules()` es `synchronized` en cada petición y el refresco bloquea a todas las peticiones (hasta 7 s); `DynamicAuthConfigurer.allows` reconstruye los matchers en cada petición.
- **L3 (Media)**: no valida el bearer ni mapea claims a authorities `ROLE_APP_ROL`; cada API lo implementa por su cuenta (SDK-01..04 pendientes).
- **L4 (Baja)**: 16 tests, sin umbral de cobertura; propiedad `allowedOrigins` sin uso; la librería no se prueba contra el servidor real; la lógica de decisión está duplicada en el servidor (`EndpointPolicyService.allows`).

## 4. portal-admin

- **W1 (Media)**: solicita `offline_access`; el refresh sobrevive al logout SSO y la SPA no puede recibir back-channel logout (BFF pendiente).
- **W2 (Media)**: servido en el mismo origen que el IdP; un XSS en el portal tendría acceso a los flujos del OP (CSP lo mitiga).
- **W3 (Media)**: e2e reales sin usuarios con MFA; la experiencia de recarga con MFA no está probada.
- **W4 (Baja)**: el superadmin ve, descarga e imprime la tarjeta de coordenadas completa de otro usuario al darla de alta.
- **W5 (Baja)**: e2e reales dependen de compilar dentro de auth-server (`PortalE2eServer`); el CI del portal solo ejecuta el modo simulado. El comprobador de contrato usa expresiones regulares y no verifica permisos.
- Positivo: oauth4webapi con PKCE, nonce, `at_hash`, `sub` contrastado con UserInfo, sin tokens en storage, refresh sin reintentos, control de carreras y reautenticación con `prompt=login`/`max_age=0`.

## 5. Hoja de ruta

El orden de fases es razonable. Ajustes recomendados:

1. Cerrar BAS-03 de verdad: commits por incremento, migración limpia a GitHub, CI coordinado.
2. Añadir al backlog antes de MFA-01: A1, A2, M1, M3, M11 (adelantar OPS-04), L1.
3. Decidir si el MFA se reutiliza dentro de la sesión SSO y probarlo con usuarios con MFA.
4. Separar MFA-03 (step-up) de las passkeys usando los factores actuales.
5. Adelantar SDK (F6) y BFF (F5).
6. Evaluar Spring Authorization Server y el soporte WebAuthn de Spring Security antes de F9.
7. Consolidar la documentación en documentos vivos y archivar los informes fechados.
