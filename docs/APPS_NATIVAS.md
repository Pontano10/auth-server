# Aplicaciones nativas (móvil) junto a la sesión web

Nota de diseño (Residencia AR-2, 27-11-2026). Explica cómo una aplicación nativa de un consumidor llama a su API con un *access token* de Auth Server sin romper la sesión web que ya usa su backend. **No crea nada**: el cliente se da de alta solo cuando el consumidor lo pida (en Residencia, si la aplicación instalable M-01 se queda corta, M-10/T-04).

## Qué ya ofrece Auth Server

- **Cliente público con PKCE** (OAuth 2.1, RFC 8252): sin secreto, `authorization_code` + `refresh_token`, PKCE `S256` obligatorio.
- **Redirección nativa**: URI de esquema privado basado en dominio invertido (`es.construk.residencia:/oauth2redirect`), `https` con enlace verificado de la app (App Links / Universal Links, preferible) o loopback `http://127.0.0.1` en escritorio. Comparación exacta con lo registrado (`OAuthUris.isSafeRedirect` y el registro del cliente).
- **Navegador del sistema** (Custom Tabs / `ASWebAuthenticationSession`), nunca un WebView: el login, el MFA, las passkeys y la marca de la aplicación funcionan igual que en la web.
- **Refresh tokens con rotación** y detección de reutilización; TTL por cliente ([LIMITES_POR_AMBITO.md](LIMITES_POR_AMBITO.md)).
- **DPoP opcional por cliente** (P2.24): ata el token a una clave del dispositivo; recomendable en móvil cuando la API del consumidor lo verifique.
- **Back-Channel Logout y bloqueo**: bloquear a la persona en la aplicación invalida el refresh en el siguiente uso; el access token vive lo que diga su TTL (corto, 5 min).

## Diseño recomendado

1. Un **cliente público nuevo** en la misma aplicación (`residencia-gestion-movil`), con la **misma audiencia** que la API (`RESIDENCIA`), scopes `openid profile email offline_access`, el perfil de sesión **«Aplicación móvil»** (`MOBILE_APP`, [SESSION_SECURITY.md](SESSION_SECURITY.md)) u otro elegido expresamente. Ojo: desde los perfiles de sesión, un cliente creado sin duraciones hereda el perfil Equilibrado (acceso 5 min, refresco de 1 día como máximo y 30 min sin uso), que cerraría la sesión de una app nativa tras media hora inactiva. Nunca reutilizar el cliente confidencial del backend: su secreto no puede ir en una app.
2. El backend del consumidor añade una **segunda cadena de seguridad** solo para `Authorization: Bearer` (servidor de recursos con el SDK `auth-rs-lib`: firma, `iss`, `aud`, caducidad y, si se activa, DPoP), separada de la cadena de sesión por cookie + CSRF de la web. Los permisos se deciden igual que hoy, por la identidad (`iss` + `sub`), no por el cliente.
3. Los datos de salud siguen las mismas reglas de auditoría en las dos cadenas; la app no guarda datos en claro fuera del almacén seguro del sistema (Keychain / Keystore) y guarda allí solo el refresh token.

## Riesgos y decisiones pendientes

- Un móvil perdido con la sesión abierta: refresh con caducidad corta, MFA exigido por cliente si el consumidor lo decide y bloqueo desde la aplicación (API de máquina) como respuesta.
- El esquema privado puede ser suplantado por otra app instalada: preferir enlaces `https` verificados.
- Cuando el consumidor lo pida: crear el cliente (portal o `config/apps/<app>.json`), una prueba de flujo con un cliente de prueba y su fila en [plan/entradas/](plan/entradas/README.md).
