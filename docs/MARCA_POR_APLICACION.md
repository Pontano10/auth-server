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

## Pendiente

Idiomas y textos alternativos por idioma, marca de la pantalla de consentimiento y marca de los correos. Los correos hoy no saben qué aplicación inició la acción (MFA, verificación, recuperación son de la cuenta), así que su marca por aplicación necesita antes propagar la aplicación de origen; las pantallas alojadas siguen solo en español.

## Exportar e importar

La exportación de configuración incluye `branding` (título, color, mensaje y logo) de cada aplicación que lo tenga. Al importar, un documento sin `branding` deja la marca como está; con `branding` se valida igual que en el panel y se informa como acción `MARCA` (`CREAR`/`ACTUALIZAR`/`SIN_CAMBIOS`).
