# Registro abierto por aplicación (P2.13)

Una aplicación puede dejar que cualquier persona cree su cuenta desde su inicio de sesión. Origen:
STARGOLD AS-1. **Apagado por defecto**; el diseño y el análisis de amenazas están en
[plan/REGISTRO_ABIERTO.md](plan/REGISTRO_ABIERTO.md).

## Recorrido

1. En el login (desde la aplicación) aparece **Crear cuenta** solo si la aplicación lo permite
   (`GET /register/options?transaction_id=…`; `404` si no).
2. La persona escribe su correo (y acepta los términos si la aplicación los define). `POST
   /register/request` responde siempre `202` igual exista o no la cuenta; el trabajo se hace en la
   outbox.
   - Correo nuevo → enlace de confirmación (24 h, un solo uso) a `register.html#<enlace>`.
   - Correo con cuenta → aviso («ya tienes cuenta», con enlace a recuperar contraseña). No se crea
     nada ni se concede ningún rol.
3. Con el enlace (en el fragmento de la URL, nunca en el servidor) elige usuario y contraseña
   (política de fortaleza y filtraciones). `POST /register/confirm` crea la cuenta con el correo ya
   verificado y **solo el rol por defecto de la aplicación**. Abrir la página (`GET`) no consume el
   enlace.
4. **Vuelta a la aplicación (P2.19, DA-13).** Si el enlace se abre en el **mismo navegador** que
   pidió el alta y su inicio de sesión sigue abierto (10 minutos), la respuesta de `/register/confirm`
   incluye `continue`: la cuenta queda con sesión iniciada (evidencia `pwd`, identificador de sesión
   nuevo) y se retoma el `authorize` original, que sigue aplicando MFA obligatorio, consentimiento y
   el resto de controles. El vínculo navegador ↔ solicitud vive en la sesión y es de un solo uso.
   En **otro navegador** o con el inicio de sesión caducado se crea la cuenta igual, pero no se inicia
   sesión: la persona vuelve a su aplicación y entra con su contraseña. Nunca se inicia sesión con
   solo el enlace. Auditoría: `SELF_REGISTRATION_SIGNED_IN`.
5. Si dos altas eligen a la vez el mismo usuario, la segunda recibe `422 username` y su enlace sigue
   valiendo.

## Límites

| Qué | Valor | Al superarlo |
|---|---|---|
| Solicitudes por IP | 10 / hora (y 10 / minuto en el filtro general) | `429` + `Retry-After` |
| Solicitudes por correo y aplicación | 3 / hora y 1 cada 60 s | respuesta uniforme, sin envío |
| Solicitudes por aplicación | 300 / hora | `429` + `Retry-After`, auditoría `REGISTRATION_FLOOD` |
| Confirmaciones por IP | 20 / hora (30 / minuto en el filtro) | `429` |
| Secretos erróneos por solicitud | 5 | la solicitud se invalida |

## Configuración (superadministrador, con step-up al escribir)

```http
GET /admin/apps/{appCode}/self-registration
PUT /admin/apps/{appCode}/self-registration
    {"enabled":true,"defaultRole":"cliente","termsVersion":"2026-11","termsUrl":"https://…"}
```

El rol por defecto es **obligatorio para activar** y debe ser de la propia aplicación (no vale
`GLOBAL`); el sistema no puede saber si un rol es «sin privilegios», así que lo decide quien
configura (el portal lo avisa). Si hay `termsVersion`, la petición debe aceptar esa versión exacta;
versión y fecha quedan en la solicitud. `termsUrl` solo HTTPS. Portal: Aplicación → Seguridad →
**Registro abierto**. Auditoría: `CONFIGURE_APP_SELF_REGISTRATION`, `SELF_REGISTRATION_REQUESTED`,
`SELF_REGISTRATION_COMPLETED`, `REGISTRATION_FLOOD` (sin correos en claro).

## Anti-bots

Hay un campo trampa (*honeypot*): si llega relleno se responde igual y no se envía nada. El punto de
extensión para un desafío de terceros (CAPTCHA) **no está implementado todavía**: se añadirá cuando
se elija proveedor (DA-06).

## Datos y retención

La solicitud guarda el correo **sellado** (se borra al consumir) y solo su HMAC para límites. Las
solicitudes caducadas sin consumir se borran (con su correo sellado) al llegar nuevas peticiones; las
consumidas conservan versión y fecha de los términos, sin correo. Migración aditiva `2026-11-19_self_registration.sql`.
