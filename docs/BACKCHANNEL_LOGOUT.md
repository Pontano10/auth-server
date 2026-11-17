# Back-Channel Logout y outbox

El cliente debe disponer de un endpoint HTTPS capaz de validar un `logout_token` firmado y
cerrar sus sesiones. La capacidad implementada sigue
[OpenID Connect Back-Channel Logout 1.0, errata set 1](https://openid.net/specs/openid-connect-backchannel-1_0.html).
El [ADR 0010](adr/0010-outbox-y-backchannel-logout.md) describe las garantías y límites.

## Configuración del operador

Ejemplo ilustrativo para un RP interno. Sustituir origen y dirección por el servicio real:

```yaml
oidc:
  backchannel:
    destinations:
      "[https://rp.example.com]":
        - "10.20.30.40"
identity:
  outbox:
    worker-enabled: true
    max-attempts: 5
    retry-seconds: 30
    poll-millis: 1000
```

Los corchetes conservan la clave completa del mapa al hacer binding de Spring.
Desde REC-01, `identity.outbox` controla el worker compartido de logout y correo;
`oidc.backchannel` contiene exclusivamente la política de destinos. La configuración es
canónica para preproducción: no se conserva el prefijo antiguo del worker.
El origen se escribe en minúsculas, sin slash final; HTTPS/443 se representa sin puerto.
Se permiten hasta ocho IP numéricas por origen. Se usan esas IP para conectar, en el orden
indicado, manteniendo el nombre TLS y la confianza del almacén estándar de la JVM.
No se resuelve DNS ni se hereda el proxy del sistema. Una IP privada o loopback requiere
la autorización explícita de ese origen y dirección; no existe una excepción por cliente.
Una configuración con URI/IP inválida o límites de reintento fuera de rango impide arrancar.

El mapa autoriza el origen y sus direcciones; el administrador de la aplicación elige la ruta
del endpoint dentro de ese origen. Los permisos sobre este fichero pertenecen al operador.

Por defecto no hay destinos permitidos. Un cambio de IP requiere actualizar esta configuración.
No se aceptan HTTP, credenciales en URL, fragmentos ni redirects durante la entrega.
Los timeouts son 3 s de conexión y handshake y 5 s de lectura; no se consume el cuerpo
de respuesta. Un límite absoluto de 45 s cancela respuestas lentas por goteo antes de que
expire la lease de 60 s.

### En desarrollo

No hay una lista permitida especial para desarrollo. Un nombre como `host.docker.internal` se rechaza
(`DESTINATION_BLOCKED`) porque no se resuelve DNS, y tampoco se acepta HTTP. Para probar el aviso en
local hay que cumplir las mismas reglas: publicar el endpoint del cliente por HTTPS con un certificado
en el que confíe la JVM del servidor y autorizar su origen con la IP fija del contenedor o del
anfitrión:

```yaml
oidc:
  backchannel:
    destinations:
      "[https://marketplace.dev.example]":
        - "172.28.0.10"
```

Si no merece la pena montarlo, la sesión local de la aplicación puede cerrarse por su propio logout;
lo que no se prueba entonces es la propagación desde el servidor.

## Registro administrativo y portal

Crear/editar el cliente desde el portal o con los campos siguientes en las APIs administrativas:

```json
{
  "backchannelLogoutUri": "https://rp.example.com/oidc/logout?tenant=example",
  "backchannelLogoutSessionRequired": true
}
```

También se aceptan como entrada `backchannel_logout_uri` y
`backchannel_logout_session_required`. Son los nombres de metadata OIDC; la respuesta de
administración conserva camelCase, como el resto de su API. El registro sigue siendo estático.
Para desactivar, enviar URI vacía y `backchannelLogoutSessionRequired: false` en una misma
actualización. La URI se valida contra la configuración del operador antes de persistirla.
Un cliente público también puede registrar un endpoint HTTPS seguro que reciba la notificación.
Una SPA necesita un receptor en su backend. En esta entrega `portal-admin` administra los
campos; su propia recepción de logout depende del BFF pendiente en BFF-04.

Discovery anuncia `backchannel_logout_supported` y `backchannel_logout_session_supported`.
Los ID Tokens de sesiones web contienen `sid`; una renovación conserva el original.
El Logout Token incluye el `sid` del binding de ese cliente y su `sub`, audiencia exacta,
`iss`, `iat`, `exp`, `jti`, `events`, `typ=logout+jwt` y firma de una clave publicada de ID Tokens.
Su vigencia es de 120 s y no contiene `nonce`.

## Recepción, reintentos y operación

El RP valida firma/algoritmo, issuer, audiencia, tiempos, evento y sid/sub antes de borrar
estado y credenciales de su sesión. Debe responder 200; se admite 204. Un token inválido
recibe 400. Una sesión ya cerrada sigue siendo un éxito. Conviene deduplicar por issuer/jti
y responder 200 a repeticiones válidas. No se admite usar un ID Token como Logout Token.

La outbox confirma la revocación local antes del envío. HTTP 408, 429, 5xx y fallos de red
permiten reintento; otros estados terminan en `DEAD`. Cada intento emite un JWT con firma,
tiempos y `jti` nuevos; el identificador de evento interno y la sesión `iss`/`sid`/`sub` se
conservan. Así no se asigna el mismo identificador a JWT distintos. El RP trata el cierre
de una sesión ya cerrada como éxito y puede deduplicar la repetición exacta de un JWT
por issuer/jti. No hay entrega exactamente una vez. El cambio o
eliminación del registro evita enviar un evento antiguo a un destino nuevo.

Consulta de diagnóstico sin payload ni tokens:

```sql
SELECT status, COUNT(*) AS events, MIN(created_at) AS oldest
FROM identity_outbox GROUP BY status;
SELECT id, event_type, attempts, available_at, lease_until, last_error
FROM identity_outbox WHERE status = 'DEAD' ORDER BY completed_at DESC LIMIT 100;
```

`OUTBOX_DEAD` queda en auditoría y se emite un ERROR con identificador/tipo/código. Configurar
la observabilidad del despliegue para avisar por esta señal y por antigüedad de pendientes.
No reenviar filas manualmente sin diagnosticar el RP y evaluar los efectos. Retención y métricas
de despliegue siguen en OPS-01/OPS-04; esta entrega no activa servicios de alertas externos.

El cierre ordinario conserva las concesiones offline; los cierres explícitos de dispositivo,
globales y de credenciales mantienen su revocación anterior. El borrado de la sesión web del RP
no equivale a invalidar instantáneamente un access JWT validado localmente. La expiración
silenciosa de cookies/HttpSession exige los plazos propios del RP; no dispara por sí sola
una entrega de logout. No se declara HA ni certificación del perfil Logout OP.
