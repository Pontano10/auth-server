# ADR 0017: step-up para operaciones privilegiadas

Fecha: 2026-10-18. Decisión implementada en MFA-03 (primer incremento, servidor).

## Decisión

Las operaciones que cambian claves, privilegios, secretos o factores exigen evidencia reciente
del actor, validada por `PrivilegedStepUp` sobre la concesión persistida detrás del access token
presentado (`RecentIdentityAuthentication`), nunca sobre claims del token ni `amr` del navegador:

- Login con contraseña en los últimos cinco minutos, sesión OP viva, binding no revocado y época
  de seguridad vigente.
- Si el actor tiene segundo factor (`requireMfa` o `mfaMethod`), además prueba MFA vigente; para
  WEBAUTHN, UV y credencial con prueba reciente. Inscribir un factor eleva al momento el nivel
  exigido a los tokens ya emitidos.
- Sin segundo factor basta la contraseña reciente (nivel `pwd`). Así un despliegue sin MFA no se
  bloquea; la política global puede exigir MFA a los administradores para subir el nivel.

Cada step-up satisfecho se audita (`STEP_UP`) con acción, nivel y versión de política
(`step-up-v1`). El rechazo devuelve 403 `reauthentication_required`, que el portal ya traduce y
resuelve con `prompt=login&max_age=0`.

Operaciones cubiertas: claves de firma (alta, activación, publicación, cifrado), clientes (alta,
cambio, borrado), administradores de aplicación, cambios de grupos (miembros, administradores, roles, atributos, edición y borrado), roles de usuario, alta y edición de usuarios,
tarjeta de coordenadas (emisión y política) y políticas de seguridad global y por aplicación.
La recuperación de factores ya aplicaba `requireMfa` (REC-04) y no cambia.

## Consecuencias

- Sin cambios de esquema ni de protocolo; `acr` no se emite hasta definir un catálogo verificable.
- Queda para el siguiente incremento: aviso y botón de reautenticación comunes en portal-admin
  para todas las pantallas cubiertas y aceptación del navegador.
