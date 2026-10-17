# ADR 0010: outbox transaccional y OIDC Back-Channel Logout

Fecha: 2026-10-16. Estado: aceptado para SES-05.

## Contrato

El cierre de SSO, la revocación explícita de dispositivo y la revocación global/de credenciales
generan una notificación para cada binding OP/cliente con destino registrado. La invalidación
local y la inserción del evento se confirman en la misma transacción, bajo los bloqueos de
usuario y sesión existentes. Ningún envío HTTP forma parte de esa transacción.

El `sid` de ID Token y Logout Token es el UUID opaco del binding, distinto por cliente y
sesión OP. No es la cookie HTTP ni el identificador global de la sesión OP. La renovación
offline conserva el `sid` original; no establece una nueva sesión SSO. El logout ordinario
conserva las concesiones offline; la revocación explícita conserva su alcance anterior.

Se implementa [Back-Channel Logout 1.0 con errata set 1](https://openid.net/specs/openid-connect-backchannel-1_0.html):
POST de formulario con `logout_token`, firma con la clave de ID Tokens, tipo `logout+jwt`,
`iss`, `aud` del cliente, `sub`, `sid`, `iat`, `exp` de 120 segundos, `jti` y `events`.
Se omite `nonce`. Discovery anuncia soporte de backchannel y de sesión. El registro
administrativo expone `backchannelLogoutUri` y `backchannelLogoutSessionRequired`;
no se añade registro dinámico. Se envía siempre `sid`, también cuando el RP no lo exige.

## Entrega y recuperación

`identity_outbox` contiene tipo, clave única de evento y payload, sin JWT ni credenciales.
`OutboxHandler` permite registrar entregadores para futuros eventos. La clave de deduplicación
es tipo/binding. El llamador serializa su agregado; la restricción única actúa de segunda barrera.

El worker consulta hasta 20 eventos vencidos. Una actualización condicional reclama cada
evento y confirma una lease de 60 segundos antes de enviar. La finalización bloquea solamente
el evento y comprueba el identificador de lease para impedir que un worker antiguo sobrescriba
al nuevo. Una caída después del POST puede causar una repetición: la garantía es **al menos
una vez**, con clave de evento estable dentro de la outbox y efectos idempotentes en el RP.
No se promete exactamente una vez. Cada intento firma un JWT nuevo con tiempos vigentes
y un `jti` único para esa emisión, conforme a [RFC 7519, 4.1.7](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.7).
Se conservan `iss`, `aud`, `sid` y `sub`: repetir el cierre de esa sesión debe ser éxito aunque
ya esté cerrada. La retransmisión del mismo JWT puede deduplicarse además por issuer/jti.

HTTP 200/204 confirma; errores de red, 408, 429 y 5xx permiten reintento. Otros estados,
incluidos redirects, son terminales. Por defecto hay cinco intentos y espera exponencial
de 30/60/120/240 segundos, limitada a una hora. Una lease abandonada se recupera; si se agotó
el último intento, pasa a `DEAD`. Se persisten estado/motivo y auditoría `OUTBOX_DEAD`, y
se emite ERROR con identificador/tipo/código, sin token, sujeto, URI ni cuerpo de respuesta.
El sistema de observabilidad del despliegue debe recoger esta señal y los eventos pendientes.

## Política de red

Los clientes solo pueden registrar un destino cuyo origen HTTPS figure en la configuración
del operador. Cada origen tiene direcciones IP numéricas explícitas. El transporte conecta
a esas direcciones sin DNS ambiente, conserva nombre HTTPS/SNI y validación de certificado,
no usa proxies del sistema, cookies ni redirects, y no tiene reintentos HTTP automáticos.
Un límite absoluto de 45 segundos cancela la petición antes de vencer su lease, incluso
si llegan cabeceras por goteo y no se alcanza el timeout individual de lectura.
Esto permite RPs privados autorizados sin abrir acceso general a la red interna. Un cambio
de dirección requiere actualizar la configuración del operador. Una URL de registro no puede
introducir excepciones de red. Se rechazan userinfo, fragmentos, puertos inválidos y URLs largas.

El emisor comprueba nuevamente la política al entregar. Si se elimina el cliente o cambia su
URI, el evento anterior termina con `REGISTRATION_CHANGED`, sin enviar al nuevo destino.
La configuración de destinos sigue siendo una frontera de confianza del operador.

## Límites

El envío por instancia es secuencial, con leases coordinadas en la base de datos; esto no
convierte las sesiones HTTP ni los límites de IP en distribuidos. El worker debe estar activo
en al menos una instancia y disponer de las claves de firma. Un logout no garantiza que un
RP caído haya terminado su sesión hasta recibir y validar la notificación. La expiración
silenciosa de una HttpSession no genera por sí sola un evento; una sesión OP caducada observada
durante nueva autenticación sí cierra sus bindings. El RP conserva sus propios plazos de sesión.

No se añade Front-Channel Logout, Session Management iframe, cifrado de Logout Tokens,
algoritmos por cliente, interfaz de reenvío manual ni servicio externo de alertas. La outbox
conserva eventos terminales para diagnóstico; su retención y métricas de despliegue forman
parte de OPS-01/OPS-04. No se modifica la certificación ni la aceptación HA.
El portal administra la configuración; su propio receptor de logout requiere el BFF de BFF-04.
