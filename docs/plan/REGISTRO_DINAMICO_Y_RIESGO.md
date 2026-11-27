# Diseño: registro dinámico de clientes (P2.8) y riesgo avanzado (P2.11)

Estado reconciliado el 27-11-2026: P2.8 sigue siendo propuesta pendiente de consumidor y alcance. P2.11 ya tiene señales de intentos y automatización para step-up; quedan medición y evidencia. La decisión firme es sin GeoIP y sin bloqueo por riesgo; no se reabre por esta propuesta.

## P2.8 Registro dinámico (RFC 7591)

- **Endpoint:** `POST /register`, protegido por un *initial access token* emitido desde el panel (un solo uso o con cuota, caducidad corta, ligado a una aplicación y a un conjunto máximo de scopes). Sin registro abierto.
- **Metadatos aceptados:** `redirect_uris` (HTTPS o loopback, sin comodines), `grant_types` (solo `authorization_code`, `refresh_token`, device), `token_endpoint_auth_method` (`private_key_jwt`, `none` con PKCE), `scope` (subconjunto del tope del token), `client_name`, `jwks`/`jwks_uri`.
- **Límites:** cuota de clientes por aplicación, límite por IP y por token, clientes nuevos en estado `pending` hasta que una persona administradora los apruebe (opcional por aplicación).
- **Seguridad:** `software_statement` firmado como opción futura; `client_secret` solo se devuelve una vez y se guarda con hash; auditoría `CLIENT_REGISTERED/UPDATED/DELETED`.
- **RFC 7592 (gestión):** es Experimental. Propuesta: no implementarlo; la gestión sigue por el panel y la API de administración.

## P2.11 Riesgo avanzado

- **Alcance vigente:** ráfagas de intentos y User-Agent automatizado, con el contexto de navegador/IP ya observado que describe [TOTP.md](../TOTP.md#acceso-inusual-segundo-factor-por-riesgo). No se añaden GeoIP, país, ASN ni velocidad geográfica; una ampliación futura necesitará necesidad demostrada y nueva decisión de Cons.
- **Respuesta:** nunca bloqueo automático; solo step-up (MFA o reautenticación) y aviso a la persona usuaria, reutilizando el aviso de nuevo acceso y el step-up actuales.
- **Privacidad y retención:** reutilizar los registros y la retención vigentes de [PRIVACIDAD.md](../PRIVACIDAD.md), sin inventar perfiles geográficos ni nuevos plazos. La explicación debe identificar la señal que motivó el paso extra.
- **Recuperación:** quien falle el step-up conserva la recuperación normal por correo; las cuentas privilegiadas nunca se bloquean por riesgo.
- **Medición:** contadores de aciertos y falsos positivos en métricas antes de endurecer umbrales.

## A decidir con Cons

1. ¿Hay ya clientes automatizados de confianza que justifiquen P2.8? Propuesta: esperar a tenerlos.
2. ¿Se descarta RFC 7592? Propuesta: sí.
GeoIP está fuera del alcance vigente por decisión de Cons; no es una confirmación pendiente para continuar P2.11.
