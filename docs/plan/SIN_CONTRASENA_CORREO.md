# Diseño: inicio sin contraseña por correo (P2.6)

Estado: implementado con los valores propuestos, apagado por defecto, con interruptor global para superadministradores en el portal; guía en [EMAIL_LOGIN.md](../EMAIL_LOGIN.md). Cons puede cambiar cualquiera de las decisiones de abajo. Pendiente de esta propuesta: activarlo por aplicación o cliente (hoy solo hay interruptor global).

## Propuesta

- Código de 8 dígitos de un solo uso enviado al correo verificado (mismo mecanismo y plantilla que los códigos OTP de #149), con caducidad de 10 min y consumo único atómico.
- Solo para cuentas con correo verificado y con la opción activada en el ámbito que corresponda (global < aplicación < cliente, desactivado por defecto; el global fija el tope).
- Respuesta idéntica exista o no la cuenta (sin enumeración); el envío se limita por cuenta, por IP y globalmente, y el contador global de fallos (#156) también cuenta los códigos erróneos.
- Máximo 5 intentos por código; al agotarlos se invalida.

## Decisiones que necesita Cons

1. **Garantía:** el correo es un factor único. Propuesta: cuenta como L1 (nunca L2/L3) y no sustituye a un segundo factor obligatorio: si el ámbito exige MFA, tras el código se pide el segundo factor.
2. **Quién puede activarlo:** propuesta, solo superadministración en el global y cada aplicación dentro de ese tope.
3. **Cuentas privilegiadas:** propuesta, prohibido para roles administrativos.

## Pruebas previstas

Consumo único bajo concurrencia, caducidad, enumeración (tiempos y respuestas), límites de abuso, interacción con MFA obligatorio y con el bloqueo global, y e2e de navegador.
