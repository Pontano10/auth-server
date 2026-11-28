# WebAuthn: motor y contrato de factores

MFA-01 aporta el motor y MFA-02 integra registro, autenticación, gestión y recuperación
limitada. La configuración permanece desactivada por defecto. El [ADR 0015](adr/0015-webauthn-y-contrato-de-factores.md)
explica la biblioteca y el [ADR 0016](adr/0016-passkeys-interactivas-y-recuperacion.md) fija las transacciones.

## Activación

```yaml
identity:
  passkeys:
    enabled: true
    rp-id: identity.example.test
    origins: [https://identity.example.test]
    name: Mi identidad
    login-requires-uv: true
    challenge-lifetime-seconds: 300
    max-credentials: 10
    minimum-interval-seconds: 5
    sso-lifetime-seconds: 300
```

Las variables `IDENTITY_PASSKEYS_*` de `application.yml` permiten la misma configuración.
El RP ID no incluye esquema, puerto ni contexto. El origen sí incluye el puerto cuando
no es el predeterminado. Las cookies de sesión deben viajar por HTTPS. El portal abre
`/passkeys` en el issuer configurado; no recibe respuestas WebAuthn ni guarda llaves.

La configuración se valida al arrancar: retos de 30 a 300 segundos, de 1 a 20 credenciales,
intervalo de 1 a 60 segundos y reutilización SSO de 0 a 3600 segundos. Cero desactiva la
reutilización silenciosa de MFA; la prueba de la transacción actual sigue siendo válida.
El plazo SSO también se aplica a las pruebas de los factores heredados integrados.

## Entrar solo con passkey (sin contraseña)

Apagado por defecto. Con `identity.passkeys.passwordless: true` (`IDENTITY_PASSKEYS_PASSWORDLESS=true`)
la pantalla de login muestra «Entrar con passkey» además del formulario de contraseña, que sigue
funcionando.

- El navegador pide un reto (`POST /login/passkey/options`), lo firma una passkey detectable del
  dispositivo y el servidor lo comprueba (`POST /login/passkey/verify`). No se escribe el usuario:
  la propia passkey indica a quién pertenece.
- El reto vive solo en la sesión del navegador, caduca (`challenge-lifetime-seconds`) y se gasta
  en el primer intento, bueno o malo. Los dos puntos tienen límite de intentos por IP.
- Siempre se exige verificación de usuario (huella, cara o PIN), aunque `login-requires-uv` sea
  falso. Passkey con verificación equivale a algo que tienes más algo que eres o sabes, así que
  no se pide un segundo factor ni el aviso de acceso inusual.
- La sesión queda con `amr` `hwk mfa urn:construk:amr:webauthn`, sin `pwd`. Las operaciones que
  exigen contraseña reciente (gestionar passkeys, acciones privilegiadas) piden entrar con
  contraseña. La caducidad de la contraseña no se aplica porque no se usa.
- Una passkey retirada, una cuenta deshabilitada o con el segundo factor bloqueado no entran.
- Solo funcionan las passkeys creadas como detectables (`residentKey: preferred` al inscribirlas;
  la mayoría de móviles y gestores de contraseñas lo hacen). Las llaves físicas antiguas sin esa
  capacidad siguen valiendo como segundo factor, pero no para entrar solas.
- Auditoría: `PASSKEY_LOGIN`.

## Despliegue de la política

Configura y habilita primero el RP. Para exigir WEBAUTHN por cliente a usuarios que ya tienen
correo o tarjeta como factor, inscribe antes sus llaves desde una sesión que permita completar
su factor actual. Después aplica la política del cliente. La ausencia de llaves no activa un
fallback a correo o tarjeta: rebajaría la garantía solicitada. Un alta con contraseña sola tampoco
sustituye factores existentes. Conserva una segunda llave y respaldos nuevos emitidos con UV.

## Uso

- Inscripción inicial: contraseña reciente; si ya hay factores o passkeys, también MFA
  reciente. La opción «Exigir passkeys» establece WEBAUTHN para toda la cuenta y prevalece
  sobre una selección de factor más débil en el cliente. No permite crear administrativamente
  una cuenta que exija una passkey inexistente.
- Login: contraseña y assertion WebAuthn en la transacción validada. Registro y gestión
  exigen UV; la política puede permitir solo UP en el login ordinario. Una assertion UP sin UV
  no autoriza gestión de llaves ni emisión de códigos de respaldo.
- Gestión: listado sin claves públicas ni IDs de autenticador; retirada con prueba reciente.
  No se puede retirar la última llave de una cuenta que exige WEBAUTHN. Añadir o retirar
  revoca sesiones, concesiones y tokens mediante la época común y exige nueva autenticación.
- Recuperación: genera códigos previamente desde el portal tras MFA reciente con UV. Después
  de contraseña reciente, un código de un solo uso habilita únicamente el alta de una nueva
  llave durante cinco minutos, en esa sesión y transacción. No aprueba MFA, consentimiento ni
  autorización de aplicación. El alta con UV retira las llaves anteriores del RP, invalida el
  lote de respaldo, revoca globalmente y exige entrar con contraseña y la nueva llave.
  La pérdida simultánea de todas las llaves y de los códigos requiere un procedimiento
  operativo posterior; un reset administrativo de tarjeta no degrada una cuenta WEBAUTHN.

Los POST llevan CSRF, presupuesto persistente de opciones e intentos y límite HTTP. Cada reto
está ligado al usuario, navegador, sesión OP, transacción, propósito, época, política y momento
de contraseña. La fila de usuario serializa altas, assertions y recuperación: la verificación
solo actualiza una copia de la credencial hasta confirmar la transacción, consume el reto y
registra auditoría. Los cambios avisan al email verificado mediante el outbox existente.

La evidencia de factor (método, momento, credencial, UV, política y transacción) acompaña a
sesión OP, código y concesión. UP es obligatorio en todas las verificaciones. El refresh conserva
la prueba original; no rejuvenece `auth_time`. La reutilización SSO contrasta época, política,
credencial activa y recencia, y `prompt=none` devuelve error si falta alguna garantía.
La sesión compartida retiene una prueba por método; completar después un TOTP conserva la
credencial WebAuthn y su clase. Se comprueba cada prueba por separado, sin reconstruir pruebas
desde `amr`. P2.25-A está implementado en `codex/mfa-evidencia-factores`, pendiente de CI e
integración. El MFA WebAuthn admite un primer acceso por correo o federación; la gestión de
credenciales sigue exigiendo contraseña reciente.

## Dos clases de passkey

Para la política de MFA ([MFA.md](MFA.md)) una passkey es «llave de seguridad» (`WEBAUTHN_KEY`) si sus transportes registrados son solo `usb`, `nfc` o `ble`, y «biometría o passkey del dispositivo» (`WEBAUTHN_PLATFORM`) en otro caso o si no se conocen. Las dos son de nivel 3; un ámbito puede aceptar solo una. El reto es único: se limitan `allowCredentials` a la clase aceptada y se comprueba al terminar.

## Componentes entregados

`FactorProviderRegistry` centraliza capacidades y AMR. `currentMfaMethod` solo admite los métodos
que ya emite una ceremonia integrada; la recencia sigue exigiendo además el marcador `mfa`,
la concesión activa y las comprobaciones anteriores. Estar en el catálogo no concede acceso.

| Proveedor                                            | Operativo              | Garantía y función                                                       |
| ---------------------------------------------------- | ---------------------- | ------------------------------------------------------------------------ |
| EMAIL_CODE / `otp`                                   | Sí                     | Código por correo; no acredita resistencia al phishing ni UV WebAuthn    |
| COORDINATE_CARD / `urn:construk:amr:coordinate_card` | Sí                     | Factor de coordenadas; no se presenta como passkey                       |
| RECOVERY_CODE / `urn:construk:amr:recovery_code`     | Sí                     | Contingencia de un uso; conserva REC-04 y sus límites                    |
| WEBAUTHN / `urn:construk:amr:webauthn`               | Sí, si está habilitado | Prueba criptográfica integrada; UV adicional para gestión y recuperación |

`WebAuthnPolicy` es configuración de confianza construida por el servidor. Acepta RP ID ASCII
minúsculo, hasta 253 caracteres y etiquetas de hasta 63; rechaza IP, comodines y componentes
HTTP. Acepta de uno a ocho orígenes HTTPS cuyo host sea exactamente el RP ID, sin path, query,
fragmento o userinfo, con puerto válido. Conserva una copia inmutable. No deriva confianza de
`Host`, cabeceras proxy ni campos del solicitante. No realiza comprobación de propiedad del
DNS ni de lista de sufijos públicos: el operador debe seleccionar un host que controle.

Ejemplo del adaptador interno:

```java
var policy = new WebAuthnPolicy(
    "identity.example.test", Set.of("https://identity.example.test:8443"), true);
var verifier = new WebAuthnVerifier(policy);
```

Un despliegue en `/auth-server` utiliza el mismo RP ID y origen que uno en `/`; los contextos
HTTP no aíslan credenciales. No se admiten subdominios implícitos, cross-origin, iframes ni
asociaciones de aplicaciones nativas en este primer contrato. HTTPS es obligatorio también
en el laboratorio de este adaptador.

## Verificación y errores

El adaptador usa WebAuthn4J Core 0.31.11.RELEASE para CBOR, COSE y verificación WebAuthn.
Jackson 3 se alinea en 3.2.3 y las anotaciones compartidas en 2.22, como requiere su BOM;
la importación anterior del BOM Jackson 2 por Spring Boot no debe imponer anotaciones 2.21.
El análisis de dependencias y la batería completa comprueban la combinación resuelta.
El manager de registro non-strict se utiliza únicamente con attestation none; el adaptador
rechaza cualquier otro formato antes de verificar. Admitir attestation de fabricante exigiría
un contrato de confianza y validadores propios de ese formato, sin ampliar esta excepción.

- Registro: propósito REGISTRATION o RECOVERY_ENROLLMENT, reto esperado de 32 bytes, origen
  y RP ID exactos, tipo `webauthn.create`, UP y UV, algoritmo ES256 o RS256 y attestation `none`.
- Autenticación: propósito AUTHENTICATION o PRIVILEGED_ACTION, tipo `webauthn.get`, reto,
  origen, RP ID, firma, credential ID permitido y propietario esperado. `CredentialBinding`
  contiene sujeto, propietario y user handle obtenidos del servidor. El user handle se
  contrasta si la respuesta lo incluye; su ausencia no elimina el control del propietario.
- La política puede permitir UP sin UV en autenticación ordinaria. Registro, recuperación y
  acciones privilegiadas exigen UV. UP se exige en todos los casos.
- Se admiten credenciales sincronizadas y contador cero; se rechazan cambios de BE, BS sin BE
  y retrocesos de contador no cero. Un autenticador sincronizado no acredita custodia hardware.
- La entrada se acota a 65.536 caracteres; exige un objeto JSON con response, tipo public-key,
  id/rawId coherentes y Base64URL sin padding. Rechaza propiedades duplicadas. En registro
  contrasta también el ID con el incluido en los datos del autenticador.
- Errores de JSON, conversión, contexto o verificación producen `IllegalArgumentException`
  con mensaje genérico, sin adjuntar la respuesta ni una causa con datos recibidos. La capa
  interactiva devuelve un rechazo genérico y conserva el presupuesto de intentos.

La instancia no es un bean ni un filtro de autenticación. **Una firma válida no emite una
sesión, grant o AMR.** La biblioteca actualiza contador, BS y UV inicializada en el objeto
`CredentialRecord` recibido tras verificar. El servicio utiliza un snapshot separado de la
entidad persistente y aplicará sus cambios dentro de la transacción final; no debe confiar
en dirty checking para confirmar antes las comprobaciones de contexto y consumo del reto.

## Contrato implementado en MFA-02

1. Crear credenciales de propietario obligatorio, RP ID, credential ID único y user handle
   aleatorio estable de 32 bytes por identidad/RP, sin email ni otros datos personales.
   Persistir clave pública COSE, contador, UV inicializada, BE/BS, transports informativos,
   etiqueta acotada y fechas; nunca claves privadas. Alta y retirada con prueba reciente.
2. Retos aleatorios de 32 bytes, plazo absoluto de hasta cinco minutos y un solo uso, ligados
   a sujeto, sesión OP, transacción, época, propósito y versión de política. Generación de
   opciones y verificación por POST con CSRF y límites. El motor no consume retos: reutilizar
   el mismo reto ante el motor aislado no es una protección contra replay.
3. Bloqueo/CAS y consumo atómico, comprobaciones tras esperar el bloqueo, revocación común y
   auditoría. Una credencial ajena o contexto caducado no debe producir mutación persistente.
4. Integrar opciones de navegador, serialización de bytes, cancelación, caducidad, alta,
   listado y retirada. No activar filtros alternativos que eludan la sesión OP del producto.
5. Evidencia persistida de método, momento real, credencial y UP/UV; reutilización de MFA SSO
   solo con época, política, credencial y recencia vigentes. Refresh no rejuvenece la prueba;
   `prompt=none` no abre interacción. Añadir pruebas OIDC con usuarios que sí requieren MFA.
6. Recuperación limitada a re-enrolamiento cuando la política exige passkey; correo, tarjeta
   o respaldo no sustituyen silenciosamente una garantía WebAuthn. La acción concreta y sus
   parámetros se vinculan en MFA-03 y se aceptan de forma ampliada en MFA-04.

## Verificación y límites

Las pruebas construyen un autenticador de ensayo con claves EC/RSA y firmas JCA, sin simular
el verificador. Comprueban casos válidos y rechazos por firma/contexto/propietario, flags,
contador, política UP/UV y entradas incompletas. No demuestran compatibilidad de cada
navegador, biometría, PIN, dispositivo físico o proveedor de sincronización. Esa matriz tiene
aceptación propia; no se afirma certificación WebAuthn, FIDO u OpenID.

El [informe de MFA-02](history/PLAN_ACCION_AVANCE_MFA02_2026-10-18.md) identifica resultados y límites
de la integración actual; el de MFA-01 conserva la evidencia histórica del motor. El formato OPAQUE/JWT continúa afectando al access token;
WebAuthn no cambia el formato firmado del ID token ni añade grants OAuth/OIDC.

La batería de navegador dedicada se ejecuta con `scripts/verify_browser.sh --passkeys` o `scripts/verify_browser.ps1 -Passkeys` en Windows:
Chromium, HTTPS local y autenticador virtual CTAP2 con UV y credenciales sincronizables,
para access tokens OPAQUE y JWT. Utiliza las [operaciones WebAuthn de CDP](https://chromedevtools.github.io/devtools-protocol/tot/WebAuthn/).
No sustituye aceptación con llaves físicas, plataformas, PIN o biometría reales; esa aceptación se
registra aparte en la [matriz manual](MFA_MANUAL_MATRIX.md) (MFA-04).

Al pasar de otro método a WEBAUTHN obligatorio se invalidan también los respaldos anteriores.
El titular genera un lote nuevo después de entrar con su passkey y UV. Añadir una llave a una
cuenta que ya exige WEBAUTHN conserva ese lote; la recuperación limitada sí lo destruye.
