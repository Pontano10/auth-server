# Diseño: Device Authorization Grant, RFC 8628 (P2.7)

Estado: propuesta; sin código. Se implementará tras acordar los puntos marcados.

## Flujo

1. El dispositivo llama a `POST /device_authorization` con `client_id` (y autenticación de cliente si es confidencial) y `scope`. Recibe `device_code` (secreto largo, solo se guarda su hash), `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in` (600 s) e `interval` (5 s).
2. El usuario abre `/device` en otro dispositivo, inicia sesión con el flujo normal (contraseña, MFA, passkeys), escribe el `user_code` y ve **qué aplicación y qué permisos** pide, con el nombre del cliente. Aprueba o deniega con un POST protegido por CSRF.
3. El dispositivo sondea `POST /token` con `grant_type=urn:ietf:params:oauth:grant-type:device_code`. Respuestas: `authorization_pending`, `slow_down` (+5 s al intervalo), `access_denied`, `expired_token` o los tokens.

## Decisiones de seguridad

- **User code:** 8 caracteres de un alfabeto sin vocales ni ambiguos (`BCDFGHJKLMNPQRSTVWXZ`, ~34 bits), formato `XXXX-XXXX`, comparación sin distinguir mayúsculas ni guion, guardado como hash. Entrada limitada por IP y por sesión (5 fallos y se bloquea la entrada 15 min) para impedir fuerza bruta.
- **Device code:** 256 bits aleatorios, caducidad 10 min, **un solo canje** (marcado atómicamente), sondeo limitado por código y por cliente.
- **Anti-phishing:** la pantalla de aprobación muestra cliente, aplicación, scopes y el aviso «solo continúa si has iniciado esta acción en tu dispositivo»; no se precarga el código desde la URL salvo `verification_uri_complete` generado por el servidor, y aun así hay que pulsar Aprobar.
- **Consentimiento:** se reutiliza el consentimiento existente (recibo de consentimiento) y el nivel de autenticación exigido por el cliente; sin sesión reciente se pide reautenticación.
- **Emisión de tokens:** la aprobación crea la concesión con el mismo ciclo de vida que el código de autorización (familia, sesión OP, revocación y auditoría `DEVICE_APPROVED/DENIED/REDEEMED`). El `id_token` solo si se pidió `openid`.
- **Configuración:** el grant `urn:ietf:params:oauth:grant-type:device_code` se activa **por cliente** (desactivado por defecto); los límites de caducidad e intervalo son globales con tope.
- **Descubrimiento:** se publica `device_authorization_endpoint` y el grant solo cuando algún cliente lo tiene habilitado.

## Pruebas previstas

Canje único bajo concurrencia, caducidad, `slow_down`, denegación, fuerza bruta del user code, cliente sin el grant, scopes no permitidos, revocación de la concesión y e2e de navegador con aprobación y denegación; interoperabilidad con un cliente de referencia.

## A confirmar con Cons

1. ¿Se permite el grant a clientes públicos (CLI sin secreto)? Propuesta: sí, con scopes limitados y sin `offline_access` por defecto.
2. ¿Se muestra el nombre del dispositivo o la IP que inició el flujo en la pantalla de aprobación? Propuesta: sí, la IP aproximada, como en los avisos de nuevo acceso.
