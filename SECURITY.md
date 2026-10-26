# Política de seguridad

## Notificar una vulnerabilidad

No abras una issue pública. Usa la notificación privada de GitHub:
**Security → Report a vulnerability** en este repositorio
(<https://github.com/construk/auth-server/security/advisories/new>).

Incluye la versión o el commit afectado, los pasos para reproducirlo y el impacto que
observas. Se acusa recibo en un plazo de 7 días y se coordina contigo la publicación del
aviso y de la corrección.

## Versiones soportadas

Solo recibe correcciones la rama `main` y la última release publicada.

## Alcance

auth-server es el servidor de autorización OpenID Connect del conjunto: sesiones, tokens,
factores de autenticación, recuperación de cuenta y administración. El portal (`apps/portal-admin`), el SDK (`libs/auth-rs-lib`) y la suite e2e viven en este mismo
repositorio, así que sus vulnerabilidades se notifican aquí.

El programa de seguridad y los controles verificados están en
[docs/security/SECURITY_PROGRAM.md](docs/security/SECURITY_PROGRAM.md).
