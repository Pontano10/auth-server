# Política de seguridad

## Notificar una vulnerabilidad

El repositorio es privado y no tiene colaboradores externos, así que no hay un canal público ni
un buzón dedicado: las vulnerabilidades las detecta y tramita directamente el propietario del
proyecto, que registra la corrección en una PR y la deja trazada en
[docs/security/SECURITY_PROGRAM.md](docs/security/SECURITY_PROGRAM.md). No publiques los detalles
en una issue.

Si el repositorio pasa a ser público o admite colaboradores, hay que habilitar entonces el aviso
privado de GitHub (**Security → Report a vulnerability**) y actualizar este apartado.

## Versiones soportadas

Solo recibe correcciones la rama `main` y la última release publicada.

## Alcance

auth-server es el servidor de autorización OpenID Connect del conjunto: sesiones, tokens,
factores de autenticación, recuperación de cuenta y administración. El portal (`apps/portal-admin`), el SDK (`libs/auth-rs-lib`) y la suite e2e viven en este mismo
repositorio, así que sus vulnerabilidades se notifican aquí.

El programa de seguridad y los controles verificados están en
[docs/security/SECURITY_PROGRAM.md](docs/security/SECURITY_PROGRAM.md).
