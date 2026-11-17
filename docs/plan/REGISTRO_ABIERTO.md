# Propuesta de diseño: registro abierto por aplicación (P2.13, STARGOLD AS-1)

Estado: **aprobada por Cons e implementada** (17-11-2026; guía vigente: [../REGISTRO_ABIERTO.md](../REGISTRO_ABIERTO.md)). Desviaciones respecto a esta propuesta: ver DA-11 en `decisiones-por-defecto.md`. Parte de DA-06 y fija las cifras que esa decisión
dejaba abiertas. Cons puede cambiar cualquier cifra o la sección «A decidir» antes de implementar.

## 1. Objetivo y alcance

Que una persona se dé de alta sola en una aplicación que lo permita, sin invitación, y continúe el
`authorize` original. Capacidad `self-registration`: **apagada por defecto, activable por
aplicación** (solo superadministrador, con step-up y auditoría). Sin activarla, no existe ninguna
ruta pública nueva que responda distinto de hoy (404 uniforme).

Fuera de alcance: registro por federación (ya existe el primer inicio de sesión por dominio),
proveedor anti-bots concreto, GeoIP, aprobación manual de altas.

## 2. Recorrido (dos pasos, correo primero)

Decisión central: **no se pide usuario ni contraseña hasta haber demostrado el correo**. Así el
primer paso no puede revelar si el correo o el usuario existen, y no se guarda ninguna credencial de
cuentas no verificadas.

1. **Solicitud** `POST /register` (desde el enlace «Crear cuenta» del login, que conserva la
   transacción `authorize` en `PreAuthContext`): correo + aceptación de términos (versión vigente) +
   token del desafío anti-bots (si hay verificador configurado). Respuesta **siempre la misma**
   (202 + pantalla «Si el correo es válido, te hemos enviado un enlace»), exista o no la cuenta.
   - Correo nuevo → se crea una solicitud pendiente y se envía el enlace de confirmación.
   - Correo ya registrado → se envía un aviso distinto («ya tienes cuenta: iniciar sesión /
     recuperar contraseña») y **no se crea nada ni se concede ningún rol**.
   - Correo bloqueado por límite → misma pantalla (no se envía) y se cuenta para el límite.
2. **Confirmación** `GET /register/confirm#…` muestra el formulario; `POST` consume. Se pide
   usuario, nombre (opcional) y contraseña con confirmación, validados con la política de fortaleza
   y `BreachedPasswordChecker` (misma lógica que `InvitationService.accept`, que se factoriza y
   reutiliza). Crea la cuenta con `emailVerifiedAt` fijado (el enlace es la prueba de posesión,
   ADR 0012), un rol **por defecto de la aplicación** y, al terminar, retoma el `authorize`
   original (la sesión de alta termina en la pantalla de login con la transacción intacta; no se
   inicia sesión automáticamente: la persona se autentica con su contraseña recién creada).

El enlace de confirmación es un secreto de 32 bytes aleatorios, solo se guarda su hash, caduca a las
24 h, es de un solo uso y se consume bajo bloqueo de fila (patrón de invitaciones). El `GET` nunca
consume (los escáneres de correo precargan enlaces). El enlace va en el fragmento o se pega en el
formulario, no en logs ni en `Referer` (`Referrer-Policy: no-referrer`).

## 3. Modelo de datos (migración aditiva, compatible con `volver`)

- `oidc_app_self_registration` (por aplicación): `app_id` PK/FK, `enabled`, `default_role_id`
  (rol de la propia app, no administrativo), `terms_version`, `terms_url`, `updated_at`.
  Ausencia de fila = apagado.
- `oidc_registration_request`: `id` (uuid), `app_id`, `email_hash` (HMAC con clave del servidor, para
  límites y deduplicación sin guardar el correo en claro tras caducar), `email_sealed`
  (`SecretEnvelope`, se borra al consumir o caducar), `secret_hash`, `terms_version`,
  `terms_accepted_at`, `created_at`, `expires_at`, `consumed_at`, `client_id` (marca/idioma del
  correo). Índices por `email_hash`+`app_id` y `expires_at`; purga con la retención existente.
- Los términos aceptados quedan también en el usuario creado (`terms_version`, `terms_accepted_at`
  por aplicación en la tabla de vínculo) para RGPD y reaceptación futura.
- Sin cambios en `oidc_user`.

## 4. Límites (cubos en BD, `JdbcRateLimitStore`, ADR 0019)

| Cubo | Valor de partida | Al superarlo |
|---|---|---|
| Solicitudes por IP (agregado /24 en IPv4, /56 en IPv6 si se confía en el proxy) | 10 / hora | `429` + `Retry-After` |
| Solicitudes por correo (hash) y aplicación | 3 / hora y 1 cada 60 s | pantalla uniforme, sin envío |
| Solicitudes por aplicación (cortacircuitos) | 300 / hora | `429`/`503` + `Retry-After`, alerta y auditoría `REGISTRATION_FLOOD` |
| Intentos de confirmación por solicitud | 5 | solicitud invalidada |
| Confirmaciones por IP | 20 / hora | `429` |
| Correos pendientes por correo (hash) | 1 vigente: reenviar cancela la anterior | — |

El `429` por IP o por cortacircuitos delata solo el límite, no la existencia de cuentas. El límite
por correo **no** devuelve `429` (si lo hiciera, revelaría que ese correo se está usando); responde
con la pantalla uniforme.

## 5. Anti-enumeración y uniformidad

- Misma respuesta, mismo código, mismas cabeceras y forma exista o no el correo; el envío se hace
  **por la outbox** (asíncrono), así la latencia no depende de si hay correo que enviar o de si SMTP
  tarda. Prueba: comparar respuesta y orden de magnitud de tiempo en ambos casos.
- El nombre de usuario se pide tras verificar y su colisión solo se ve con el enlace en la mano.
- El aviso a un correo ya registrado va con el mismo remitente y plantilla de marca por aplicación,
  sin enlace de confirmación ni de alta.
- Sin mensajes de error distintos para «correo inválido» más allá de la sintaxis básica del
  formulario (validación local, sin consultar la BD).

## 6. Anti-bots (punto de extensión)

Interfaz `RegistrationChallengeVerifier` con una implementación por defecto «sin desafío» (activable
por aplicación: `challenge = none | provider`). Si se configura un verificador y falta o falla el
token → mismo comportamiento uniforme que un límite. No se incluye ningún proveedor (DA-06); cuando
se elija, será una dependencia saliente por la política de destinos de `oidc.backchannel.destinations`.
Se añade además un campo trampa (honeypot) y un tiempo mínimo de formulario (2 s) como defensa barata
que no depende de terceros.

## 7. Análisis de amenazas (STRIDE)

| Amenaza | Vector | Mitigación |
|---|---|---|
| **S**poofing | Registrar el correo de otra persona | Cuenta solo tras confirmar con enlace al buzón; sin sesión hasta autenticarse con contraseña |
| **S** | Secuestro de cuenta preexistente por registro | El correo existente nunca crea ni modifica nada; solo aviso |
| **T**ampering | Cambiar rol o app en el formulario | Rol y app salen de la configuración y de la solicitud guardada, nunca del cuerpo del POST |
| **R**epudiation | «Yo no acepté los términos» | Versión, fecha y app guardadas; auditoría `SELF_REGISTRATION_REQUESTED/COMPLETED` sin datos personales en claro |
| **I**nfo disclosure | Enumerar correos o usuarios | Respuesta uniforme, aviso por correo, outbox, usuario tras verificar, sin diferencia de tiempos |
| **I** | Correo en logs/Referer | Correo sellado y borrado; enlace con `no-referrer`; nada en URL de servidor |
| **D**oS | Inundar buzones de terceros (bombardeo de correo) | Límite por correo (3/h, 60 s) y por IP; cortacircuitos por aplicación |
| **D** | Llenar la BD de solicitudes | Caducidad 24 h, purga, límite por aplicación |
| **E**levation | Obtener roles privilegiados | `default_role` validado: solo roles no administrativos de esa app; solo el superadministrador con step-up lo cambia |
| Abuso entre apps | Alta en app A para entrar en B | La solicitud está ligada a `app_id`; sin rol en B no hay acceso a B (acceso cruzado probado) |

## 8. Compatibilidad y contratos

- Apagado = comportamiento actual intacto; el login solo muestra «Crear cuenta» si la app lo activa
  (cambio visible solo con la capacidad encendida). Sin cambios en claims, scopes ni SDK.
- Configuración exportable/importable: la sección `selfRegistration` de `ConfigTransferService`
  (opcional; los documentos antiguos siguen siendo válidos).
- Reglas de acceso explícitas en `SecurityConfig` para `/register**` (anónimo), más entrada en el
  catálogo (`capabilities.json`) y pantalla de portal en Aplicación → Seguridad.
- ES/EN al 100 % en pantallas y correos (login por idioma del navegador).
- Accesibilidad WCAG 2.2 AA: errores asociados a campos, no solo color, teclado completo.

## 9. Pruebas previstas

Enumeración (respuesta y tiempo iguales con correo existente/inexistente), límites (IP, correo,
cortacircuitos, `Retry-After`), enlace de un solo uso y concurrente, caducidad, `GET` que no consume,
acceso cruzado entre apps, rol por defecto no administrativo, migración, auditoría sin datos
personales, e2e de navegador del recorrido completo (solicitud → correo → confirmación → login →
`authorize` original) con el buzón de pruebas ya existente (`tests/e2e/specs/email-smtp`), y carga k6
del endpoint de solicitud.

## 10. A decidir con Cons (propuesta entre paréntesis)

1. ¿Rol por defecto obligatorio por aplicación o se permite alta sin rol (cuenta vinculada pero sin
   permisos)? (obligatorio, no administrativo).
2. ¿Caducidad del enlace 24 h? (sí; las invitaciones siguen en 7 días).
3. ¿Iniciar sesión automáticamente tras la confirmación para reducir fricción? (no: el primer
   inicio con contraseña recién creada es la prueba de que la recuerda; se puede revisar).
4. Cifras de la sección 4 (las de partida son conservadoras para ~80 inicios simultáneos año 1).
