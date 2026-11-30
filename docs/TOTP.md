# App autenticadora (TOTP) y contraseñas filtradas

## TOTP como segundo factor

Un usuario puede usar una app autenticadora (Google Authenticator, Aegis, 1Password y similares)
como segundo factor. Sigue RFC 6238: HMAC-SHA1, 6 dígitos, pasos de 30 segundos, con una
tolerancia de un paso a cada lado por si el reloj del móvil va desviado.

**Activar** (Perfil → Seguridad → App autenticadora):

1. Vuelve a iniciar sesión con contraseña si han pasado más de cinco minutos.
2. Pulsa **Configurar app**. El servidor crea una clave nueva y la muestra una sola vez, como
   QR y como texto.
3. Escribe el código de 6 dígitos que muestra la app y pulsa **Activar**. Cinco códigos
   erróneos cancelan la inscripción pendiente.

Al activarse, la cuenta pasa a exigir MFA con método `TOTP` y se envía el aviso de cambio de
factor por correo. El login muestra «Abre tu app autenticadora…» en lugar de enviar un correo.
Los respaldos de [FACTOR_RECOVERY.md](FACTOR_RECOVERY.md) siguen sirviendo si se pierde el móvil.

**Quitar**: exige haber entrado hace menos de cinco minutos con MFA. La cuenta vuelve a
`EMAIL_CODE` si tiene correo; si no, deja de exigir MFA.

### Detalles de seguridad

- La clave se guarda cifrada con la clave del servidor (AES-GCM, ligada al usuario). Nunca se
  devuelve después de la inscripción. Al rotar la clave de cifrado, mantén la anterior en el
  anillo mientras queden claves sin reescribir (el `rewrap` actual solo cubre las claves de firma).
- Cada paso de tiempo se acepta una vez por usuario (`last_step`): un código capturado no se
  puede reutilizar.
- Los fallos de login cuentan en el mismo límite de intentos y bloqueos que el resto de factores.
- El AMR del ID token es `urn:construk:amr:totp` junto a `pwd` y `mfa`. No es resistente al phishing.
- API del titular: `GET /admin/user/{id}/totp`, `POST …/totp/enroll`, `POST …/totp/confirm`,
  `DELETE …/totp`. Tabla `oidc_user_totp` (migración `db/2026-10-28_totp.sql`).
- Ajuste: `IDENTITY_TOTP_ISSUER` (nombre que ve el usuario en su app; por defecto «Auth Server»).

### Si se pierde el móvil

Sin móvil y sin códigos de respaldo, un superadministrador solicita la reposición desde la ficha
del usuario (con referencia de evidencia) y **otro** superadministrador distinto la aprueba, igual
que con la tarjeta de coordenadas. Al aprobarla se borra el TOTP, la cuenta pasa a código por
correo, se invalidan los respaldos, se cierran todas sus sesiones y se avisa por correo. La cuenta
necesita un correo válido; este paso no admite un correo nuevo. El usuario puede volver a
activar TOTP después. Queda en la auditoría como `TOTP_RESET`.

## Aviso de inicio de sesión desde un navegador nuevo

Cuando una cuenta con correo verificado completa un inicio de sesión desde un navegador (huella
del User-Agent) que no había usado antes, recibe un correo con la aplicación, la hora (UTC) y el
navegador, y la indicación de cambiar la contraseña y cerrar sesiones si no lo reconoce. No se
avisa del primer inicio de sesión de una cuenta ni se repite para el mismo navegador. Se
desactiva con `IDENTITY_NOTIFICATIONS_NEW_SIGN_IN=false`. El correo no incluye IP ni credenciales
y no lleva enlaces.

## Aviso de contraseña correcta y segundo paso fallido

Si alguien escribe bien la contraseña pero falla el segundo paso (código TOTP, correo, llave o
tarjeta), la persona recibe un correo bilingüe con la aplicación, la hora (UTC) y el navegador, y
la indicación de cambiar la contraseña si no fue ella (ASVS 6.3.5). Se envía una vez por serie de
fallos: el primero tras un acceso correcto o tras un bloqueo; los siguientes intentos no repiten el
aviso. No aplica al código de inicio por correo (ahí no hay contraseña detrás). Solo con correo
verificado. Se desactiva con `IDENTITY_NOTIFICATIONS_SECOND_FACTOR_FAILED=false`.

## Acceso inusual: segundo factor por riesgo

Si la persona ya ha iniciado sesión antes y ahora entra desde un navegador **y** una dirección IP que
nunca había usado (se comparan solo los hashes ya guardados, no hay datos nuevos), el servidor pide
un segundo factor aunque la política de la aplicación no lo exija: el código de la app autenticadora
si la tiene activada, o un código enviado a su correo verificado. Si cambia solo el navegador o solo
la red, no se pide nada (cambiar de wifi o de móvil es normal). Sin correo verificado no se puede
enviar el código y no se pide. El primer inicio de sesión de una cuenta tampoco se cuestiona. Cada
vez queda en la auditoría como `RISK_STEP_UP`; el correo «nuevo inicio de sesión» sigue enviándose
aparte. Con `prompt=none` el cliente recibe `interaction_required`. Se desactiva con
`IDENTITY_RISK_STEP_UP=false`.

Se piden el mismo segundo factor, con la misma auditoría (`RISK_STEP_UP`, con el motivo en el detalle:
`NEW_BROWSER_AND_NETWORK`, `FAILED_BURST` o `AUTOMATED_AGENT`), en otros dos casos:

- **Ráfaga de fallos:** al menos `IDENTITY_RISK_FAILED_BURST` (por defecto 5; 0 lo desactiva) contraseñas
  erróneas de esa cuenta en los últimos `IDENTITY_RISK_FAILED_WINDOW_MINUTES` (30) minutos, aunque el
  navegador y la red sean conocidos.
- **Navegador automatizado:** el User-Agent es de un script o biblioteca HTTP (curl, wget, python-requests,
  Go, axios, Selenium, etc.). Se desactiva con `IDENTITY_RISK_AUTOMATED_AGENTS=false`. Es solo una capa
  más: un atacante puede cambiar el User-Agent.

Ninguna señal bloquea nunca el acceso y todas exigen correo verificado (o TOTP) para poder pedir el código.

## Contraseñas filtradas

Al fijar o cambiar una contraseña (cambio propio, recuperación, alta por administrador) se
comprueba contra Have I Been Pwned con el modelo de rangos: al servicio solo llegan los
**5 primeros caracteres del SHA-1**, nunca la contraseña. Si aparece en filtraciones públicas se
rechaza con «Esa contraseña aparece en filtraciones públicas. Elige otra.»

- `IDENTITY_PASSWORD_BREACH_CHECK`: `hibp` (por defecto) o `off`.
- Si el servicio no responde en 2 segundos, la contraseña se acepta y se anota un aviso en el
  log: un fallo externo no debe impedir cambiar contraseñas.
- Requiere salida HTTPS a `api.pwnedpasswords.com`. En entornos sin salida, usa `off`.
- Las pruebas del repositorio lo desactivan (`src/test/resources/application.properties`).
