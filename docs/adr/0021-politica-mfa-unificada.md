# ADR 0021: política de MFA unificada por ámbito, rol, nivel y número de factores

Fecha: 2026-11-27. Estado: aceptado (petición de Cons del 2026-11-27).

## Contexto

El MFA estaba repartido: un interruptor y un método fijo en la pestaña Autenticación del cliente,
«MFA obligatorio» en las políticas de bloqueos de aplicación y cliente, el tope global en Seguridad
y el correo como segundo factor en otra tarjeta. Solo se podía fijar un método por cliente, no
había nivel de fiabilidad, cada inicio de sesión pedía como mucho un factor y se podía confiar en
el MFA de un proveedor externo.

## Decisiones

- **Catálogo con nivel fijo** (`MfaFactor`): llave FIDO2 y biometría/passkey del dispositivo
  (nivel 3), TOTP y push (2), tarjeta de coordenadas, correo y SMS (1). Es la clasificación
  interna adoptada con referencias a ASVS 5.0 V6, no una acreditación de conformidad. No es
  configurable. Push y SMS quedan en el catálogo como no disponibles hasta tener
  proveedor.
- **Una política por ámbito** en `oidc_mfa_policy`: exigir, métodos aceptados (encendidos y
  apagados por separado para poder heredar), nivel mínimo y factores seguidos (1–3). Se resuelve
  cliente > aplicación > global > valor por defecto, igual que el resto de límites; el «exigir en
  todas» global sigue siendo un tope.
- **Roles que solo endurecen** (`role:superadmin`, `role:admin`, `role:app-admin`): se combinan
  con el ámbito tomando lo más estricto, y aplican a cualquier aplicación.
- **Varios factores distintos**: la evidencia de cada factor va en `amr` tras el marcador `mfa`;
  un factor cuenta si es de un método aceptado; el primero debe además cumplir el mínimo propio de
  la persona. La persona puede elegir el método de cada paso entre los aceptados que tiene.
- **El MFA del proveedor externo nunca cuenta.** Se retira la confianza en `amr` del proveedor;
  el campo se mantiene en la API por compatibilidad y siempre vale `false`.
- **Compatibilidad**: las API anteriores escriben en la nueva tabla y la nueva API mantiene al día
  las columnas anteriores, para que `volver` siga funcionando. La migración copia los valores
  existentes.

## Consecuencias

- El portal tiene una vista de MFA por ámbito y la pestaña Autenticación del cliente y los paneles
  de bloqueos ya no muestran MFA.
- Activar un nivel mínimo, apagar métodos o pedir más factores puede dejar fuera a quien no tenga
  un método aceptado: el servidor rechaza combinaciones teóricamente imposibles, también en los
  clientes hijos y con las exigencias por rol, y (P2.25-B) mide antes de guardar qué cuentas
  quedarían fuera; guardarlo exige aceptar ese número y nunca se acepta dejar fuera del portal a
  quien hace el cambio ni a todos los superadministradores. Véase DA-32.
- Push y SMS necesitan una decisión de proveedor (hoja de ruta) antes de poder activarse.
