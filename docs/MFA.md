# Verificación en dos pasos (MFA)

Guía única del segundo factor: qué métodos hay, cuánto vale cada uno, dónde se configura y cómo se resuelve. Decisión de arquitectura: [ADR 0021](adr/0021-politica-mfa-unificada.md).

## Métodos y nivel de fiabilidad

Cada método tiene un nivel fijo de fiabilidad adoptado para esta política (1 bajo, 2 medio, 3 alto), con referencias a ASVS 5.0 (capítulo V6). El nivel no se configura: se configura qué nivel **mínimo** acepta cada ámbito. Esta clasificación interna no acredita por sí sola un nivel ASVS ni certificación de un autenticador; hay que evaluar los controles y la configuración efectiva.

| Método (`id`) | Nivel | Disponible | ASVS |
|---|---|---|---|
| Llave de seguridad FIDO2/U2F (`WEBAUTHN_KEY`) | 3 alto | Sí | Resistente al phishing y ligada a hardware: vale para L3 (6.3.3). |
| Biometría o passkey del dispositivo (`WEBAUTHN_PLATFORM`) | 3 alto | Sí | Resistente al phishing (6.3.3). |
| App autenticadora TOTP (`TOTP`) | 2 medio | Sí | Vale hasta L2. |
| Notificación push (`PUSH`) | 2 medio | No (falta proveedor) | Exige límite de avisos (6.6.4). |
| Tarjeta de coordenadas (`COORDINATE_CARD`) | 1 bajo | Sí | Secreto de búsqueda (6.5.1). |
| Código por correo (`EMAIL_CODE`) | 1 bajo | Sí | No vale para L3 (6.3.6). |
| Código por SMS (`SMS_CODE`) | 1 bajo | No (falta proveedor) | No vale para L3 (6.6.1). |

- Una passkey es «llave» si sus transportes son solo `usb`, `nfc` o `ble`; en otro caso (o si no se conocen) cuenta como «del dispositivo». Las dos clases se piden con un solo reto WebAuthn y el servidor comprueba después que la credencial usada es de una clase aceptada.
- Los códigos de respaldo cuentan como nivel 2 y sustituyen a un factor solo cuando la política pide **un** factor, de nivel 2 o menos, y acepta algún método que no sea passkey. Nunca valen con nivel 3, con varios factores ni donde solo cuentan passkeys (la passkey tiene su propia recuperación, [FACTOR_RECOVERY.md](FACTOR_RECOVERY.md)).
- Entrar directamente con passkey cuenta como factor solo si su clase (llave o dispositivo) es aceptada por el cliente y la política pide un único factor.
- La tarjeta de coordenadas, como el correo, espera 30 s entre retos, para que no se puedan pedir casillas hasta dar con una conocida.
- Push y SMS están preparados en el catálogo (se ven con su nivel y «Requiere proveedor») pero no se pueden activar hasta que haya proveedor (decisión de Cons, 2026-11-27).

## El segundo factor de un proveedor externo nunca cuenta

Quien entra con Google, Microsoft u otro proveedor OIDC pasa siempre por el MFA de este sistema si la política lo pide, aunque el proveedor diga que ya usó MFA. La opción «fiarse del segundo factor del proveedor» ha desaparecido: la API la sigue aceptando por compatibilidad (`trusted_mfa`), pero siempre se guarda como `false`.

## Dónde se configura

Todo el MFA está en una sola vista por ámbito, separada de bloqueos y caducidad:

- **Global:** Seguridad › MFA. Incluye las exigencias por rol.
- **Aplicación:** Apps › [app] › Seguridad › MFA.
- **Cliente:** Apps › [app] › Clientes › [cliente] › Seguridad › MFA.
- **Cada persona:** Mi cuenta › Seguridad muestra sus métodos, su nivel y si están listos, con un botón para configurarlos (app autenticadora, passkeys, verificar el correo).

En cada ámbito se fija, o se hereda del de arriba:

| Ajuste | Valores | Resolución |
|---|---|---|
| Exigir MFA | sí / no / heredar | cliente > aplicación > global; el «exigir en todas» global no se puede quitar abajo. |
| Métodos aceptados | aceptar / no aceptar / heredar, por método | cliente > aplicación > global > por defecto (todos los disponibles). |
| Nivel mínimo | 1, 2, 3 / heredar | cliente > aplicación > global > 1. |
| Factores seguidos | 1, 2, 3 / heredar | cliente > aplicación > global > 1. |

Se rechaza (400) una combinación teóricamente imposible: sin ningún método aceptado de ese nivel, o con más factores que clases de método aceptadas. Esto **todavía no comprueba** que cada cuenta existente tenga los factores necesarios, ni cubre todos los ámbitos hijos al endurecer global o roles (pendiente P2.25-B). Endurecer pide confirmación en el portal y los cambios piden step-up y quedan auditados (`MFA_POLICY_SET`, `MFA_POLICY_CLEARED`, `MFA_ROLE_POLICY_SET`, `MFA_ROLE_POLICY_CLEARED`).

### Por rol

Para cuentas de riesgo: `superadmin`, `admin` (roles globales) y `app-admin` (administrador de alguna aplicación). Un rol solo **endurece**: puede exigir MFA, subir el nivel mínimo y el número de factores (se toma el más estricto entre rol y ámbito). Se aplica a cada inicio de sesión de una cuenta que tenga el rol, en cualquier aplicación.

### El mínimo propio de cada persona

Si una persona activó por su cuenta el MFA con una app autenticadora o una passkey, ese nivel es su mínimo para el primer factor: no se le ofrece un método más débil (por ejemplo, el correo) en su lugar. Solo sube el nivel: nunca vuelve a encender un método que el ámbito no acepta; si el ámbito no acepta nada tan fuerte, vale la lista del ámbito. El método que la persona eligió se sugiere primero. Los factores adicionales pueden usar cualquier método que acepte la política.

## Varios factores seguidos

Con «factores seguidos» = N, el inicio de sesión pide N métodos **distintos**, uno detrás de otro. La página muestra «Paso X de N» y, en cada paso, «Usar otro método» con los métodos aceptados que la persona tiene configurados y aún no ha usado. Por defecto se sugiere el más fuerte. La evidencia de cada factor queda en `amr` (después del marcador `mfa`). La sesión compartida conserva además una prueba por método: momento, política y transacción; para una passkey, identificador de credencial y UV. Antes de contarlo se valida cada prueba, la época de seguridad y, para WebAuthn, la credencial activa, su propietario y RP. La clase de passkey se obtiene de esa credencial, aunque después se complete TOTP: «solo llave + TOTP» funciona en ambos órdenes. Las dos clases de passkey siguen siendo un solo método y nunca cuentan dos veces. El correo usado para entrar queda excluido de las opciones, de la elección de método y del cómputo MFA; no satisface el mínimo personal. Si la política obligatoria no se puede completar con los métodos distintos del correo que tiene la cuenta, no se envía un código de inicio (la respuesta sigue siendo uniforme). Una sesión SSO que no cumple la política de la aplicación vuelve a pasar por `/mfa`. Con más de un factor, el inicio de sesión directo con passkey no basta por sí solo: se pide el resto.

Las sesiones anteriores a P2.25-A solo conservan su última prueba demostrable: los factores anteriores que solo figuran en `amr` se piden de nuevo. Una prueba caducada o de una credencial revocada tampoco se reutiliza. La última prueba sigue acompañando al código y a la concesión; los claims y el refresh conservan su contrato anterior. No hay migración SQL.

Si la cuenta no tiene ningún método aceptado, la página lo explica y propone pedir un código de recuperación al administrador ([FACTOR_RECOVERY.md](FACTOR_RECOVERY.md)).

## API (superadministrador)

```
GET    /admin/superadmin/mfa-policy?scope=global|app|client&code=…
PUT    /admin/superadmin/mfa-policy?scope=…&code=…   {requireMfa, methods:{ID:true|false}, minLevel, factors}
DELETE /admin/superadmin/mfa-policy?scope=app|client&code=…
GET    /admin/superadmin/mfa-policy/roles
PUT    /admin/superadmin/mfa-policy/roles/{role}      {requireMfa, minLevel, factors}
```

La respuesta trae `own` (lo que fija el ámbito; `null` hereda), `inherited` (lo que heredaría), `effective` (lo que se aplica, con el origen de cada valor: `GLOBAL`, `APP`, `CLIENT`, `DEFAULT`, `GUARDRAIL`, `UNAVAILABLE`) y el catálogo. En el ámbito global, `requireMfa` es el tope «exigir en todas» y `EMAIL_CODE` es el interruptor global del correo como segundo factor.

Compatibilidad: las API anteriores siguen funcionando y escriben aquí. `requireMfa` en las políticas de bloqueos de aplicación y cliente (superadministrador) actualiza esta política. `requireMfa`/`mfaMethod` del cliente (SDK, importación de configuración, también abiertos a administradores globales) **nunca aflojan** una política fijada en la vista de MFA: si el cliente ya tiene métodos, nivel o factores propios, solo se toma «exigir». Si no, un método fijo se convierte en «solo ese método», un `mfaMethod` vacío no toca nada y un `null` deja todo como estaba. Cada cambio queda auditado como `MFA_POLICY_SET`.

## Datos y migración

Tabla `oidc_mfa_policy` (`db/2026-11-30_politica_mfa.sql`): una fila por ámbito (`global`, `app:CÓDIGO`, `client:ID`, `role:…`) con `require_mfa`, `methods_on`, `methods_off`, `min_level` y `factors`. La migración copia lo que ya había (MFA obligatorio de aplicación y cliente, método fijo del cliente). El estado del correo como segundo factor sigue en `oidc_email_mfa_override` y en la política global. Las columnas anteriores se mantienen al día al escribir, para que `volver` siga funcionando.

## Pruebas

`MfaPolicyServiceTest` (catálogo, niveles, roles, mínimo propio, cumulativo), `CumulativeMfaFlowTest` (dos factores de extremo a extremo, elección de método, nivel mínimo), `AdminApiIntegrationTest#theMfaPolicyIsOnePlacePerScopeAndRole` (API, step-up, validación, compatibilidad), `PasskeyEvidenceTest`, `PasskeyFlowTest` (llave física + TOTP en ambos órdenes, SSO y sesión anterior), `EmailLoginTest` (correo + TOTP y riesgo), `MfaEvidenceUnitTest` (serialización), `FederatedEvidenceTest` y, en el portal, `mfa-policy-panel.component.spec.ts` y `mfa-methods.component.spec.ts`.

## Estado y trabajo pendiente

La política por ámbito y rol, el catálogo y los factores acumulativos están integrados en #222. La corrección de recorridos P2.25-A está implementada en la rama `codex/mfa-evidencia-factores`, pendiente de CI e integración; eso no cierra toda la capacidad. La lista única de pendientes está en [HOJA_DE_RUTA.md](HOJA_DE_RUTA.md): P2.25-B (cuentas afectadas y ámbitos hijos), P2.25-C (asistente personal) y P2.25-D (proveedores). La adaptación del cálculo ASVS es P1.4-A y la transferencia completa de la política, incluidos roles, es P2.26. Los campos antiguos `requireMfa`/`mfaMethod` y `emailMfa` exportados no reproducen todavía toda esta política.
