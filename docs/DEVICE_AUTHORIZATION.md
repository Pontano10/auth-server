# Autorización de dispositivos (RFC 8628)

Permite iniciar sesión desde una CLI, una TV u otro dispositivo sin navegador cómodo. El dispositivo pide un código; la persona lo aprueba en su móvil u ordenador con el inicio de sesión normal (contraseña, MFA, passkeys, consentimiento).

## Flujo

1. `POST /device_authorization` (`client_id`, `scope`; autenticación del cliente si es confidencial). Devuelve `device_code`, `user_code` (`XXXX-XXXX`), `verification_uri` (`{issuer}/device.html`), `verification_uri_complete`, `expires_in` (600 s) e `interval` (5 s).
2. La persona abre `/device.html`, escribe el código y confirma la aplicación, los permisos y la IP aproximada que inició la petición. Después pasa por `/authorize` (login, MFA, consentimiento) y vuelve a `/device/callback`.
3. El dispositivo sondea `POST /token` con `grant_type=urn:ietf:params:oauth:grant-type:device_code`. Respuestas: `authorization_pending`, `slow_down` (+5 s), `access_denied`, `expired_token`, `invalid_grant` o los tokens (un solo canje).

## Configuración

- Añadir al cliente el grant `urn:ietf:params:oauth:grant-type:device_code`.
- Registrar como redirect URI `{issuer}/device/callback`.
- Los scopes deben incluir `openid` y estar permitidos para el cliente. Se admiten clientes públicos.

## Seguridad

- `device_code` y `user_code` se guardan solo como hash; el alfabeto del código evita vocales y caracteres ambiguos.
- Entrada de código limitada (10/min) y creación limitada (30/min) por el filtro de límites; sondeo limitado con `slow_down`.
- La aprobación exige sesión del navegador, CSRF y `state` de un solo uso.
- El código de autorización y su verificador PKCE quedan guardados en la fila hasta el canje (se borran al canjear) y el código caduca a los 2 min; después `expired_token`.
- Auditoría `DEVICE_APPROVED`, `DEVICE_DENIED`, `DEVICE_REDEEMED`. La retención borra las filas caducadas.
- Migración: `apps/auth-server/db/2026-11-07_device_grant.sql`.
- `grant_types_supported` no cambia por ahora; se publica `device_authorization_endpoint`.
