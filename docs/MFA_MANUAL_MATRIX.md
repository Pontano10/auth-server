# Matriz manual de passkeys con dispositivos reales (MFA-04)

Las pruebas con autenticadores **virtuales** (Chromium CDP, `scripts/verify_browser.sh --passkeys`)
y las pruebas automáticas de backend se registran en el informe de cada incremento. Esta matriz es
**solo para dispositivos físicos** y se rellena a mano; no se mezcla con resultados virtuales.

Entorno: despliegue con HTTPS real y el RP ID de producción o staging (no `localhost`). Anotar
versión de auth-server, navegador y sistema operativo en cada fila.

## Dispositivos

| Id | Autenticador | Tipo | Sincronizado (BE/BS) |
| -- | ------------ | ---- | -------------------- |
| D1 | Llave de seguridad FIDO2 USB/NFC con PIN | roaming | no |
| D2 | Windows Hello | plataforma | no |
| D3 | iCloud Keychain (macOS/iOS) | plataforma | sí |
| D4 | Google Password Manager (Android/Chrome) | plataforma | sí |
| D5 | Teléfono vía híbrido (QR/caBLE) desde escritorio | roaming | según proveedor |

## Casos

| Id | Caso | Resultado esperado |
| -- | ---- | ------------------ |
| M1 | Inscripción y login OIDC con passkey | Consentimiento; `amr` incluye `pwd`, `mfa` y `urn:construk:amr:webauthn`; `auth_time` del login |
| M2 | Cancelar el diálogo del sistema / no introducir PIN o biometría | Error genérico; sin código ni sesión elevada |
| M3 | User verification ausente (llave sin PIN configurado) | Rechazo de MFA y de operaciones privilegiadas |
| M4 | Credencial sincronizada usada en un segundo dispositivo del mismo proveedor | Login aceptado; contador 0 admitido; estado de backup actualizado |
| M5 | Origen/RP ID distinto (otro host o subdominio no autorizado) | El navegador o el servidor rechazan la ceremonia |
| M6 | Pérdida del factor: recuperación limitada con código de respaldo | Solo permite sustituir llaves; la sesión previa queda revocada; nuevo login fuerte |
| M7 | Dos pestañas completando la misma ceremonia | Una sola gana; la otra recibe error |
| M8 | Operación privilegiada (p. ej. rotar claves) más de 5 min después del login | 403 de reautenticación; tras nuevo login con passkey, permitida |
| M9 | Retirada de una passkey desde otra sesión del mismo usuario | Requiere prueba reciente propia; revoca sesiones según política |

## Registro

| Fecha | Versión | Dispositivo | Navegador / SO | Caso | Resultado | Responsable | Notas |
| ----- | ------- | ----------- | -------------- | ---- | --------- | ----------- | ----- |
| | | | | | | | |
