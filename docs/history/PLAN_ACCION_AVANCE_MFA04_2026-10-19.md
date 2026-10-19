# Avance MFA-04: validación de passkeys, recuperación y acciones privilegiadas

Fecha: **19 de octubre de 2026**. Estado: **MFA-04 completada** en local; la matriz con
dispositivos físicos queda preparada para ejecutarse y registrarse aparte.

## Cobertura existente revisada

Ya cubrían el alcance, sin cambios: `WebAuthnVerifierTest` (origen/RP ID/tipo, UP/UV, contador y
regresión, flags de backup, UV obligatorio en acciones privilegiadas), `PasskeyFlowTest` (replay y
traslado de la ceremonia, concurrencia con un solo ganador, claves sincronizadas con contador 0,
recuperación limitada ligada a transacción y época, códigos de respaldo que no saltan la política)
y `FactorRecoveryTest` (step-up auditado, concesión caducada, factor inscrito después del token).
En navegador, `e2e/tests/passkeys.spec.cjs` cubría alta, SSO, refresh, CSRF, replay y pérdida de factor.

## Entrega

- **Corrección (defensa en profundidad):** `RecentIdentityAuthentication` no comprobaba que la
  sesión OP de la concesión fuera del mismo usuario ni que el vínculo OP-cliente fuera del mismo
  cliente que la concesión. Ahora ambas discrepancias exigen reautenticación.
- `RecentIdentityAuthenticationTest`: sesión de otro usuario o nula, vínculo de otro cliente o
  nulo, concesión de otro usuario o cliente; caducidad del step-up sobre la concesión presentada;
  prueba WebAuthn que exige UV, credencial y verificación reciente (de 22 a 30 pruebas).
- E2E con autenticador virtual: sin user verification no se completa el MFA; con UV, `amr`
  incluye `pwd`, `mfa` y `urn:construk:amr:webauthn` y `auth_time` corresponde al login
  (usuario de fixture `passkey-uv`).
- [Matriz manual](../MFA_MANUAL_MATRIX.md) para dispositivos físicos, separada de los resultados virtuales.

## Validación (JDK 21, local)

- Backend: `RecentIdentityAuthenticationTest` 30, `FactorRecoveryTest` 30, `PasskeyFlowTest` 49,
  `WebAuthnVerifierTest` 31, `AdminApiIntegrationTest` 6, `BackchannelLogoutTest` 24; sin fallos.
- Navegador: el nuevo caso E2E pasa `node --check` y Prettier; no se ejecutó en local (Playwright
  exige Chromium v1248 y la descarga está bloqueada). Debe ejecutarse en CI con
  `scripts/verify_browser.sh --passkeys`.

## Pendiente

- Ejecutar la matriz con dispositivos reales y registrar los resultados.
- `acr` sigue sin emitirse hasta disponer de un catálogo verificable (MFA-03).
