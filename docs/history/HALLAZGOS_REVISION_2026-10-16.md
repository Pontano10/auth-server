# Hallazgos pendientes de revalidar — 2026-10-16

Revisión estática (solo lectura) de funcionalidades no OIDC, hecha durante la refactorización.
No se compiló ni se ejecutaron tests. Revalidar cada punto tras la refactorización; marcar como
corregido, descartado o pendiente.

## Importantes

- [ ] **1. Fallos de correo silenciosos.** `service/mail/MailNotifier.java` ignora el `EmailResult` de
  `EmailClient.send()`; sendmail no lanza excepción en fallos SMTP. Efectos: el `catch` de
  `MfaService.createChallenge` (EMAIL_CODE) nunca devuelve 503 y el usuario no recibe el código;
  `AccountSecurityService.notifyLock` pierde avisos sin rastro.
  Revalidar: test con transporte que devuelva `EmailResult.failure` → debe propagarse error.
- [ ] **2. Rate limit global tras proxy.** `web/AuthenticationRateLimitFilter.java` usa `getRemoteAddr()`
  y `application.yml` tiene `server.forward-headers-strategy: none`. Tras un proxy, el límite de
  20 POST /login por minuto es compartido por todos los usuarios; los eventos de login registran la IP
  del proxy.
- [ ] **3. DoS por Argon2 en Basic auth.** `/provision/**` y `/audiences/**` (cadena `audiencePolicies` en
  `config/SecurityConfig.java`) verifican el secreto con Argon2 (64 MB) en cada petición y no tienen
  rate limit. Basta conocer un `client_id`.

## Medios

- [ ] **4. Re-roll de celda de tarjeta de coordenadas.** `POST /mfa/resend` (`MfaController`) genera una
  celda nueva cada 30 s sin contar fallo (`MfaService.createChallenge` resetea intentos).
- [ ] **5. Apropiación de usuarios sin roles vía provisioning.** `ProvisioningService.findOrCreateUser`
  solo bloquea si el usuario tiene roles en otra app; un usuario sin roles puede ser reclamado por el
  cliente de provisioning de cualquier app (contraseña temporal, desactivar MFA).
- [ ] **6. Admin global ve todos los usuarios.** `AdminUsersController` `GET /admin/users`,
  `/admin/users/page`, `/admin/users/{userId}` no filtran por apps gestionadas (emails y bloqueos por app).
- [ ] **7. Clientes sin app.** `oidc_client.app_id` es nullable; `AdminAppService.getClient/updateClient`
  omiten `requireCanManageApp` si `app == null` → cualquier admin global puede cambiar secreto/redirects.
- [ ] **8. Huecos de auditoría.** Sin `AuditLogService.record` en: `AdminSecurityPolicyService`,
  `AdminCoordinateCardService`, `ProvisioningService`, `AdminConsentService`.
- [ ] **9. Alta sin contraseña temporal.** `AdminUsersService.createUser` y `ProvisioningService` generan
  contraseña aleatoria no temporal y no comunicada: el usuario no puede entrar. No existe recuperación
  de contraseña.
- [ ] **10. Enumeración de usuarios/bloqueo.** `web/LoginLockCheckFilter.java` redirige con
  `locked=pwd|mfa` antes de validar la contraseña.

## Menores

- [ ] `AccountSecurityService.notifyLock` envía correo dentro de la transacción con la fila del usuario bloqueada.
- [ ] `AdminCoordinateCardService.generateOrRotate`: un Argon2 por celda dentro de la transacción (lento).
- [ ] Secretos de cliente sin longitud mínima (`ClientCreateRequest`/`ClientUpdateRequest`), elegidos por el admin.
- [ ] `ProvisioningService.getUser`: error distinto si el usuario no existe o es de otra app (enumeración de IDs).
- [ ] Sin tareas de purga (códigos, tokens, eventos de login, historial, tarjetas antiguas).
- [ ] Sin borrado de usuarios ni aviso al usuario de bloqueo o contraseña temporal.

## Estado del repositorio

- [ ] Refactorización grande sin commitear desde v0.0.7 (renombrado `eu.grupoal` → `es.construk`,
  ~100 ficheros nuevos, migraciones SQL antiguas borradas).
