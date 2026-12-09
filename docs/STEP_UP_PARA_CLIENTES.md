# Step-up para aplicaciones cliente

Cómo una aplicación que usa Auth Server exige una autenticación **reciente** o **más fuerte** antes de una operación sensible (cambiar un IBAN, firmar un mandato, aprobar un abono). Es el contrato visto desde el consumidor; el comportamiento interno está en [SESSION_SECURITY.md](SESSION_SECURITY.md), [LIMITES_POR_AMBITO.md](LIMITES_POR_AMBITO.md) y [OIDC_CONFIGURATION.md](OIDC_CONFIGURATION.md).

Sigue [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) (§2 y §3.1.2.1) y [RFC 8176](https://www.rfc-editor.org/rfc/rfc8176) para `amr`. Los valores de `acr` son propios de este servidor: describen los factores completados y **no declaran ningún nivel de garantía externo** (ni NIST, ni ASVS, ni eIDAS).

## Qué recibe la aplicación en el ID token

| Claim | Significado |
|---|---|
| `auth_time` | Instante (segundos Unix) en que la persona se autenticó por última vez con su primer factor. Renovar tokens no lo cambia. |
| `amr` | Métodos realmente completados: `pwd` (contraseña), `otp` (código por correo), `mfa` (hubo un segundo factor local), `urn:construk:amr:totp`, `urn:construk:amr:webauthn`, `urn:construk:amr:coordinate_card`, `urn:construk:amr:recovery_code`, `hwk` (passkey sin contraseña), `fed` (proveedor externo). |
| `acr` | Resumen de lo anterior en una sola clase (tabla siguiente). |

| `acr` | Factores |
|---|---|
| `urn:construk:acr:single` | Un solo factor: contraseña, código por correo como único factor o proveedor externo. El segundo factor que declare un proveedor externo no cuenta. |
| `urn:construk:acr:mfa-email` | Primer factor **más código enviado por correo** (o un código de respaldo en su lugar). |
| `urn:construk:acr:mfa` | Primer factor más TOTP, passkey o tarjeta de coordenadas; también una passkey con verificación de usuario usada sin contraseña. |

Las clases están ordenadas: `mfa` satisface a quien pide `mfa-email`. Discovery las publica en `acr_values_supported`.

## Cómo pedir un step-up

Se pide en la petición de autorización (`/authorize`, también por PAR), con parámetros estándar:

| Quiero… | Parámetros |
|---|---|
| Que la persona vuelva a escribir su contraseña ahora | `max_age=0` o `prompt=login` |
| Que su última autenticación tenga como mucho N segundos | `max_age=N` |
| Contraseña + código por correo, ahora | `max_age=0&acr_values=urn:construk:acr:mfa-email` |
| Un segundo factor, sin obligar a repetir la contraseña si la sesión es válida | `acr_values=urn:construk:acr:mfa-email` |

Ejemplo:

```text
GET /authorize?response_type=code&client_id=marketplace-bff
    &redirect_uri=https%3A%2F%2Fapp.example%2Fcallback&scope=openid
    &code_challenge=…&code_challenge_method=S256&state=…&nonce=…
    &max_age=0&acr_values=urn%3Aconstruk%3Aacr%3Amfa-email
```

Comportamiento de `acr_values`:

- Si la sesión ya alcanzó un segundo factor, no se pide otro. Si no, se pide uno además de la contraseña: **TOTP si la persona lo tiene dado de alta; si no, un código por correo.** Si la persona o el cliente tienen fijado un método (passkey, tarjeta de coordenadas o TOTP), se usa siempre ese: `acr_values` nunca lo cambia por otro.
- Es una petición **voluntaria**, como define OpenID Connect: los valores desconocidos se ignoran y, si la persona no tiene ni TOTP ni correo, se inicia sesión con lo que haya. Pedir `urn:construk:acr:mfa` a quien solo puede recibir un código por correo devuelve `mfa-email`. Desde P2.18, si la persona **tiene TOTP**, `acr_values=…:mfa` le pide TOTP en lugar del código por correo (también cuando la política solo pide «algún segundo factor» y enviaría un código, y aunque la sesión ya tuviera un `mfa-email`). Única regla: `…:mfa` sube a TOTP el código por correo o la ausencia de factor; un método fijado por la persona o el cliente no se sustituye nunca (corregido en el hito del 26-11-2026: antes una passkey obligatoria se podía cambiar por TOTP con ese parámetro). Las passkeys como segundo factor de un step-up aún no se ofrecen en este camino: quien solo tiene passkey obtiene `mfa-email`. Por eso, si una operación exige `mfa`, el cliente **debe** comprobar el `acr` recibido y rechazar `mfa-email`. El BFF propio de auth-server reenvía `acr_values` (un solo valor conocido; otro devuelve `400`), además de `prompt` y `max_age`, y desde el 09-12-2026 (P2.21) **comprueba el `acr` devuelto**: si falta o es más débil que el pedido, la vuelta falla como un inicio no válido y no se crea sesión.
- Con `prompt=none` nunca se añade un factor en silencio: la respuesta es `error=interaction_required`.
- Más de 255 caracteres devuelve `error=invalid_request`.
- Dentro de la misma sesión de navegador, lo ya demostrado se conserva: las autorizaciones siguientes informan el mismo `acr` sin volver a preguntar, hasta que se exija autenticación nueva (`max_age`, `prompt=login`) o la sesión caduque.

## Lo que la aplicación **debe** comprobar

El servidor no rechaza la petición si no puede cumplirla; lo dice en el token. Por eso, antes de permitir la operación sensible, valide en el ID token recién emitido:

1. Firma, `iss`, `aud`, `exp` y `nonce`, como en cualquier inicio de sesión.
2. `acr` es una de las clases que acepta para esa operación (por ejemplo `mfa-email` o `mfa`).
3. `auth_time` está dentro de su ventana (por ejemplo, `ahora − auth_time ≤ 300`).

Si no se cumple, no ejecute la operación: explique a la persona qué le falta (por ejemplo, un correo en su cuenta). No deduzca el nivel a partir del access token: `acr` viaja en el ID token.

## Exigirlo siempre, sin pedirlo en cada petición

Si toda la aplicación (o un cliente concreto, como un backoffice) necesita segundo factor, no hace falta `acr_values`: active **MFA obligatorio** en la aplicación o en el cliente y, si quiere fijar el factor, el método del cliente. Se resuelve cliente > aplicación > global ([LIMITES_POR_AMBITO.md](LIMITES_POR_AMBITO.md)). `acr_values` es para elevar solo en operaciones puntuales.

## Compatibilidad

Cambio aditivo. Las aplicaciones que no envían `acr_values` se comportan igual que antes; solo verán un claim nuevo, `acr`, en el ID token. No hay ajustes que activar ni migración de base de datos.

## Evidencia

- Prueba de integración: `apps/auth-server/src/test/java/es/construk/authserver/StepUpAcrTest.java` (contraseña + código por correo a petición, `auth_time` actualizado, sin repeticiones, `prompt=none`, valores desconocidos y límites).
- Prueba de navegador: `tests/e2e/specs/email-smtp/step-up.spec.ts` (se ejecuta en la CI; discovery, login, código recibido por SMTP y validación de `acr`, `amr` y `auth_time`).
