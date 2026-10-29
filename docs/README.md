# Documentación

Índice único de `docs/`. Lo que toca ahora y en qué orden está en la **[hoja de ruta](HOJA_DE_RUTA.md)**;
es el punto de reanudación vigente.

## Funcionalidad del servidor

| Documento                                                  | Qué cubre                                                                                             |
| ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| [OIDC_CONFIGURATION.md](OIDC_CONFIGURATION.md)             | Perfil OIDC, formato de access token por cliente, transacciones de autenticación                      |
| [OIDC_CONFORMANCE.md](OIDC_CONFORMANCE.md)                 | Preparar y ejecutar la suite oficial de OpenID en local                                               |
| [BACKCHANNEL_LOGOUT.md](BACKCHANNEL_LOGOUT.md)             | Back-Channel Logout mediante outbox                                                                   |
| [CLIENT_CREDENTIALS.md](CLIENT_CREDENTIALS.md)             | `client_credentials` para identidades de servicio                                                     |
| [IDENTITY_NOTIFICATIONS.md](IDENTITY_NOTIFICATIONS.md)     | Notificaciones seguras de identidad                                                                   |
| [EMAIL_VERIFICATION.md](EMAIL_VERIFICATION.md)             | Verificación y cambio del correo                                                                      |
| [PASSWORD_RECOVERY.md](PASSWORD_RECOVERY.md)               | Recuperación de contraseña                                                                            |
| [FACTOR_RECOVERY.md](FACTOR_RECOVERY.md)                   | Recuperación de factores MFA                                                                          |
| [RECOVERY_UX.md](RECOVERY_UX.md)                           | Experiencia y aceptación de la recuperación                                                           |
| [WEBAUTHN.md](WEBAUTHN.md)                                 | Passkeys (WebAuthn)                                                                                   |
| [TOTP.md](TOTP.md)                                         | App autenticadora (TOTP) y comprobación de contraseñas filtradas                                      |
| [PRIVACIDAD.md](PRIVACIDAD.md)                             | Privacidad y datos personales (RGPD): qué se guarda, plazos, quién lo ve y derechos de las personas   |
| [ATRIBUTOS_E_INVITACIONES.md](ATRIBUTOS_E_INVITACIONES.md) | Atributos personalizados por aplicación (y su claim en el token) e invitación por registro            |
| [TOKEN_EXCHANGE.md](TOKEN_EXCHANGE.md)                     | Intercambio de tokens (RFC 8693): cambiar el token de una persona por otro más limitado para otra API |
| [MFA_MANUAL_MATRIX.md](MFA_MANUAL_MATRIX.md)               | Matriz de pruebas manuales de MFA                                                                     |
| [PORTAL_REDISENO.md](PORTAL_REDISENO.md)                   | Rediseño del portal de administración                                                                 |
| [SESSION_SECURITY.md](SESSION_SECURITY.md)                 | Seguridad de sesión por nivel (global, aplicación, cliente) y nivel L1 a L3                           |

## Catálogo y contratos

| Documento                              | Qué cubre                                                                                                                                                   |
| -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [capabilities.json](capabilities.json) | Mappings Spring, capacidades, rutas del portal, clasificación API-only y evidencias; validar con `npm run verify:capabilities` y `npm run verify:contracts` |

## Operación y publicación

| Documento                          | Qué cubre                                                                      |
| ---------------------------------- | ------------------------------------------------------------------------------ |
| [OPERATIONS.md](OPERATIONS.md)     | Secretos, despliegue, staging, métricas, rotación de claves, copias y rollback |
| [RELEASES.md](RELEASES.md)         | Procedimiento de release (`vX.Y.Z`)                                            |
| [../CHANGELOG.md](../CHANGELOG.md) | Cambios por versión                                                            |
| [../deploy/](../deploy/)           | Configuraciones de staging, pruebas y VPS                                      |

## Seguridad

| Documento                                                                              | Qué cubre                                                            |
| -------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| [security/SECURITY_PROGRAM.md](security/SECURITY_PROGRAM.md)                           | Programa de seguridad: controles ASVS 5.0.0, escenarios y evidencias |
| [security/ACCEPTANCE_DOSSIER_2026-10-22.md](security/ACCEPTANCE_DOSSIER_2026-10-22.md) | Dossier de aceptación y riesgos residuales                           |
| [../SECURITY.md](../SECURITY.md)                                                       | Cómo comunicar una vulnerabilidad                                    |

El objetivo vigente es ASVS L2 primero (hoja de ruta, R2).

## Decisiones de arquitectura

Los ADR de [adr/](adr/) registran cada decisión con su contexto y límites, del
[0001](adr/0001-sesiones-concesiones-y-revocacion.md) (sesiones y revocación) al
[0020](adr/0020-coordinacion-atomica-de-autorizacion.md) (coordinación atómica de autorización).

## Planes e histórico

| Documento                                                                  | Estado                                                                     |
| -------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| [HOJA_DE_RUTA.md](HOJA_DE_RUTA.md)                                         | **Vigente**: único backlog                                                 |
| [PLAN_ACCION_ESTADO.md](PLAN_ACCION_ESTADO.md)                             | Histórico: cierres y evidencia técnica por tarea                           |
| [PLAN_ACCION_IDENTIDAD_2026-10-15.md](PLAN_ACCION_IDENTIDAD_2026-10-15.md) | Histórico: diseño, secuencia y aceptación del plan inicial del 15-10       |
| [plan/](plan/)                                                             | Histórico: backlogs JSON del plan de identidad y del monorepo              |
| [history/](history/README.md)                                              | Informes de avance, revisiones y análisis fechados                         |
| [audit/](audit/)                                                           | Resultados en bruto (JSON) y sondas usadas como evidencia de esos informes |
