# Diseño: registro dinámico de clientes (P2.8) y riesgo avanzado (P2.11)

Estado: propuesta; sin código. Ambos puntos de la hoja de ruta dependen de una necesidad real todavía no demostrada, así que se deja el diseño listo y se decide con Cons.

## P2.8 Registro dinámico (RFC 7591)

- **Endpoint:** `POST /register`, protegido por un *initial access token* emitido desde el panel (un solo uso o con cuota, caducidad corta, ligado a una aplicación y a un conjunto máximo de scopes). Sin registro abierto.
- **Metadatos aceptados:** `redirect_uris` (HTTPS o loopback, sin comodines), `grant_types` (solo `authorization_code`, `refresh_token`, device), `token_endpoint_auth_method` (`private_key_jwt`, `none` con PKCE), `scope` (subconjunto del tope del token), `client_name`, `jwks`/`jwks_uri`.
- **Límites:** cuota de clientes por aplicación, límite por IP y por token, clientes nuevos en estado `pending` hasta que una persona administradora los apruebe (opcional por aplicación).
- **Seguridad:** `software_statement` firmado como opción futura; `client_secret` solo se devuelve una vez y se guarda con hash; auditoría `CLIENT_REGISTERED/UPDATED/DELETED`.
- **RFC 7592 (gestión):** es Experimental. Propuesta: no implementarlo; la gestión sigue por el panel y la API de administración.

## P2.11 Riesgo avanzado

- **Señales candidatas:** país o ASN de la IP (base GeoIP local, sin llamadas externas), IP nueva para la cuenta, ráfagas de intentos, user-agent claramente automatizado y velocidad imposible entre accesos.
- **Respuesta:** nunca bloqueo automático; solo step-up (MFA o reautenticación) y aviso a la persona usuaria, reutilizando el aviso de nuevo acceso y el step-up actuales.
- **Privacidad y retención:** se usa el dato que ya se guarda en `auth_login_event` (IP con la retención vigente de 180 días); no se añaden perfiles nuevos. La explicación al usuario dice qué señal disparó el paso extra.
- **Recuperación:** quien falle el step-up conserva la recuperación normal por correo; las cuentas privilegiadas nunca se bloquean por riesgo.
- **Medición:** contadores de aciertos y falsos positivos en métricas antes de endurecer umbrales.

## A decidir con Cons

1. ¿Hay ya clientes automatizados de confianza que justifiquen P2.8? Propuesta: esperar a tenerlos.
2. ¿Se descarta RFC 7592? Propuesta: sí.
3. ¿Se incorpora una base GeoIP local para P2.11? Propuesta: esperar a que un consumidor real (ConsGest) muestre riesgo residual.
