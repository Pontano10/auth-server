# ADR 0016: passkeys interactivas y recuperación limitada

Fecha: 2026-10-18. Decisión implementada en MFA-02; aceptación en su informe de avance.

## Decisión

Se mantienen las cadenas Spring y la sesión OP existentes. Los endpoints de passkeys requieren
la identidad de navegador, CSRF y las políticas actuales de contraseña y bloqueo del cliente
que produjo la autenticación. Una cookie procedente de una contraseña temporal o caducada
no autoriza inscripción. La prueba nativa se verifica en el servidor con el adaptador del ADR 0015.

Credenciales y retos residen en SQL. La clave pública se persiste como AttestedCredentialData
CBOR acotado; no se guardan claves privadas. El user handle es estable y se deriva del secreto
aleatorio de identidad y del RP. El hash único incorpora RP y credential ID canónico.

El bloqueo pesimista del usuario precede a toda comprobación mutable. Reto, contador, flags,
auditoría y revocación comparten transacción. Los fallos esperados consumen presupuesto y
los errores de persistencia se propagan para revertir la operación completa. Se conserva la
serialización del navegador y se comprueba invalidez de sesión tras esperar el bloqueo.

Una prueba de factor embebida conserva método, instante, credencial, UV, política y transacción.
Viaja desde navegador a sesión OP, código y concesión sin cambiar el protocolo OAuth/OIDC.
Los AMR privados tienen namespace; UV no implica biometría, dispositivo físico ni ACR elevado.
El access token sigue siendo OPAQUE o JWT según su política existente; el ID token es firmado.

SSO solo reutiliza evidencia vigente. La prueba de la transacción recién completada tiene un
plazo máximo de cinco minutos; el plazo configurable de reutilización entre transacciones puede
ser cero. Los respaldos heredados nunca satisfacen una política WEBAUTHN. En cuentas WEBAUTHN
la política de usuario prevalece sobre un override de cliente más débil.

La contingencia requiere contraseña reciente y un código de respaldo previamente emitido
tras MFA reciente (con UV para WebAuthn). Su consumo solo autoriza re-enrolamiento ligado a
transacción, navegador y época durante cinco minutos. No agrega AMR ni aprueba la autorización.
Una nueva credencial con UV sustituye las anteriores, destruye el lote y revoca todas las sesiones.
Admite sustitución incluso en el límite de credenciales, sin elevar la cuota normal.

## Límites

Esta entrega no implementa passkey como factor primario, login sin usuario, trust de attestation,
federación, recuperación humana sin respaldos, ni step-up vinculado a parámetros de una acción.
Este último conserva MFA-03. La matriz de aceptación ampliada conserva MFA-04. La confianza
RP/origen se configura explícitamente; no se infiere de Host o cabeceras proxy. No hay aceptación
de hardware, correo real, HA, despliegue público o certificación inferida de un laboratorio local.

Al pasar de otro método a WEBAUTHN obligatorio se invalidan también los respaldos anteriores.
El titular genera un lote nuevo después de entrar con su passkey y UV. Añadir una llave a una
cuenta que ya exige WEBAUTHN conserva ese lote; la recuperación limitada sí lo destruye.
