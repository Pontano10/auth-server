# ADR 0014: recuperación de factores

Fecha: 2026-10-16. Estado: implementada y validada localmente en REC-04.

Los códigos de respaldo son credenciales de posesión de 128 bits, de un uso y propósito propio.
Se entregan una sola vez al titular después de autenticar contraseña y MFA recientemente, usando
el grant persistido. Se conserva solo el digest ligado a usuario, lote e identificador. Cada lote
tiene caducidad absoluta y regenerarlo invalida el anterior. Un límite persistido por usuario
complementa los límites de origen y aplicación; cambiar navegador o cliente no reinicia intentos.

La alternativa en el paso MFA exige la contraseña y transacción existentes del navegador. No basta
un correo ni el secreto de recuperación de contraseña. El consumo se serializa por usuario; el
AMR identifica expresamente el código de respaldo. No acredita resistencia al phishing ni el
step-up de MFA-03. No se permite usarlo en lugar de futuros factores de mayor garantía sin un
contrato nuevo. Los factores actuales siguen siendo correo y tarjeta de coordenadas.

El titular puede reponer su tarjeta con autenticación reciente de contraseña y un factor admitido,
incluido un código de respaldo. La reposición invalida códigos anteriores, revoca credenciales y
sesiones, conserva MFA y envía un aviso sin secretos al correo vigente verificado. La tarjeta se
muestra una sola vez. No se envían códigos ni tarjetas por correo o URL.

Sin factores ni respaldo, dos superadministradores diferentes del titular tramitan una solicitud
con referencia de evidencia externa, plazo de quince minutos y aprobación de un uso. Ambos
requieren autenticación reciente con MFA; se revalida el permiso y época del solicitante al aprobar.
La aplicación no verifica identidad civil: los operadores deben verificarla por un procedimiento
externo documentado. La reposición no deshabilita MFA ni modifica contraseña o roles. Las rutas
de edición/aprovisionamiento no pueden modificar factores existentes ni reutilizar la generación
inicial de tarjeta como alternativa a la recuperación.

La revocación usa el servicio común y el bloqueo de usuario. Los avisos usan la outbox cifrada.
No se afirma aceptación SMTP real, HA, certificación OIDC ni recuperación de passkeys aún ausentes.

Referencia: [OWASP MFA](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html).

La reposición incluye el factor de correo: la solicitud vincula la dirección nueva y el segundo
operador revisa ese destino. La dirección queda sin verificar. El titular con MFA reciente puede
cambiarla por el flujo de REC-02; un superadmin aislado no puede hacerlo en otra identidad.
El primer uso de OTP MFA deja evidencia persistida de factor por correo, también si lo impone
solo el cliente. El aviso de incidente al correo anterior verificado conserva ese destino y
caduca en una hora; no es una prueba de autenticación y no sigue a la nueva dirección.
