# Marca por aplicación en el inicio de sesión (P2.2)

Cada aplicación puede personalizar lo que ven sus usuarios al entrar desde cualquiera de sus clientes. Todo es opcional; lo que no se define usa el aspecto por defecto.

| Campo | Regla |
| --- | --- |
| Título | Texto de hasta 80 caracteres, sin caracteres de control. Sustituye al nombre de marca. |
| Color | `#rrggbb`. Sustituye al color de acento. |
| Mensaje | Texto de hasta 280 caracteres que se muestra encima del formulario. |
| Logo | PNG, JPEG o WebP en `data:` base64, hasta 64 KB. Se comprueba que los bytes coinciden con el tipo declarado. **No se admite SVG.** |

## Cómo funciona

- Lo configura solo la superadministración en el portal: aplicación › **Marca**. API: `GET/PUT /admin/superadmin/apps/{code}/branding` (auditado como `UPDATE_APP_BRANDING`). Vaciar un campo lo borra.
- La página de login pide `GET /login/branding?transaction_id=…`. El servidor lee el cliente de **esa transacción de login en la sesión** (nunca un parámetro libre) y devuelve únicamente la marca de su aplicación, así que nadie puede enumerar marcas de otras.
- El navegador aplica los textos con `textContent`, el color tras comprobar el formato y el logo tras comprobar el `data:` otra vez; la política CSP no cambia.
- Migración: `apps/auth-server/db/2026-11-07_branding.sql` (cuatro columnas en `oidc_app`; también en `schema.sql`).

## Correos

El correo con el código de inicio de sesión (MFA por correo) usa la marca de la aplicación que inició el login: el nombre (título) en el asunto y en la cabecera, y el color como franja superior. El cliente de origen se guarda en la sesión del flujo (`origin.client`) al empezar el login. El logo no se incrusta en los correos porque muchos clientes de correo bloquean imágenes `data:`. Los correos de verificación de dirección y de recuperación de contraseña son de la cuenta, no de una aplicación, y mantienen la marca de la plataforma.

## Pendiente

Idiomas y textos alternativos por idioma (las pantallas alojadas están solo en español y necesitan un catálogo de textos antes de poder variarlas por aplicación) y marca de la pantalla de consentimiento.

## Exportar e importar

La exportación de configuración incluye `branding` (título, color, mensaje y logo) de cada aplicación que lo tenga. Al importar, un documento sin `branding` deja la marca como está; con `branding` se valida igual que en el panel y se informa como acción `MARCA` (`CREAR`/`ACTUALIZAR`/`SIN_CAMBIOS`).
