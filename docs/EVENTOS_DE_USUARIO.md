# Eventos de ciclo de vida de usuario por webhook (P2.14)

Cada aplicación puede recibir un POST firmado cuando cambia el estado de una persona vinculada a
ella. Origen: STARGOLD AS-2. **Apagado por defecto**; sin configurarlo no se encola nada.

## Eventos

| `type` | Cuándo |
|---|---|
| `user.blocked` / `user.unblocked` | Bloqueo o desbloqueo global (administrador) o en la aplicación (cliente de máquina) |
| `user.deleted` | Cuenta anonimizada por derecho de supresión (RGPD); `origin`: `self` (la propia persona) o `admin` (AR-8) |
| `user.erasure_requested` | «Eliminar mi cuenta» quedó como **petición** a la administración de la aplicación (AR-8); solo para aplicaciones que activaron ese modo en su política de borrado |
| `user.email_changed` | Cambio de correo (tras la autenticación reciente exigida) |
| `user.email_verified` | Verificación del correo |

Solo se avisa a las aplicaciones a las que la persona estaba vinculada (rol directo o por grupo; en
`user.deleted`, las que tenía antes de borrarse sus roles). Cuerpo mínimo, sin datos personales:

```json
{"id":"<uuid>","type":"user.blocked","time":1790000000,"sub":"<userId>","app":"MI_APP","timeMs":1790000000123,"scope":"app"}
```

- `scope` (solo en `user.blocked`/`user.unblocked`): `account` = bloqueo de la **cuenta entera**
  (administrador); `app` = bloqueo **solo en esta aplicación** (cliente de máquina, P2.15). Son
  independientes: un `user.unblocked` con `scope: "account"` **no** levanta un bloqueo `app`
  vigente; la persona sigue sin poder entrar en la aplicación hasta su propio desbloqueo.
- `timeMs`: el mismo instante en milisegundos, para ordenar dos cambios del mismo segundo. La
  entrega es «al menos una vez» y puede llegar desordenada: aplique solo el evento más reciente
  por persona y `scope`, y reconcilie cuando dude con `GET /provision/apps/{app}/users/{userId}`
  (`enabled` y `appBlocked`).
- Solo se avisa cuando el estado **cambia**: bloquear dos veces no envía dos eventos.
- Ambos campos son aditivos (17-11-2026): un receptor que ignore los campos desconocidos sigue
  funcionando. Los demás eventos no llevan `scope`. **Corrección (28-11-2026):** hasta P2.27 la
  entrega omitía `timeMs` y `scope` aunque se guardaban; ahora el cuerpo enviado es el evento
  completo (campos nulos omitidos).

### Borrado de una cuenta (AR-8, 08-12-2026)

```json
{"id":"<uuid>","type":"user.deleted","time":1790000000,"sub":"<userId>","app":"MI_APP","timeMs":1790000000123,"origin":"self"}
```

- Llega a cada aplicación vinculada antes del borrado con webhook activo (en la misma transacción
  que la anonimización, por la outbox, con reintentos). `origin` es aditivo: un receptor anterior
  lo ignora. Con `sub` la aplicación da de baja sola a la persona y aparta su propio rastro.
- Si la aplicación conserva el rastro (política de borrado), la identificación y los accesos
  quedan consultables con `GET /provision/apps/{app}/erased-accounts/{sub}` (scope `users.trail`,
  ver [ADMINISTRACION_POR_MAQUINAS.md](ADMINISTRACION_POR_MAQUINAS.md#rastro-de-cuentas-borradas-ar-8)).
- `user.erasure_requested` lleva `origin: "self"` y no borra nada: la persona sigue activa hasta
  que la administración la bloquee o pida el borrado. Las peticiones se listan con
  `GET /provision/apps/{app}/erasure-requests` y se cierran con `.../{id}/resolve`.
- **Para Residencia (W-33 parte 4):** activar el webhook de `RESIDENCIA` hacia su receptor
  (W-32), verificar la firma y, al recibir `user.deleted`, dar de baja a la persona con ese `sub`.

`sub` es el identificador interno (el mismo de la API de máquina), no el subject *pairwise*
(DA-09). Nombres y forma pensados para mapearse a CAEP (P3.7).

## Eventos de roles (P2.27)

Opción aparte del webhook, **apagada por defecto** («Avisar también de cambios de roles» en el
portal, o `"roleEvents": true` en `PUT /admin/apps/{app}/webhook`; si no se envía, se conserva),
para que un receptor que no los conoce no los reciba.

| `type` | Cuándo | Campos |
|---|---|---|
| `role.created` / `role.deleted` | Alta o baja de un rol de la aplicación | `role` |
| `role.updated` | Cambio de nombre o descripción | `role`; `previousRole` si se renombró |
| `user.roles_changed` | Cambian los roles directos de una persona en la aplicación, o entra o sale de un grupo que le da roles de ella | `sub` |
| `group.roles_changed` | Cambian los roles de la aplicación que da un grupo (afecta a todos sus miembros) | `group` (slug) |

Llegan tanto si el cambio lo hace un administrador en el portal como si lo hace la propia
aplicación por la API de máquina. No dicen qué roles tiene ahora la persona: el receptor los
consulta (`GET /provision/apps/{app}/users/{id}/roles`, `GET …/groups/{slug}/members` o el
próximo token). Los eventos de catálogo y de grupo no llevan `sub`. Si se apaga la opción, lo que
ya estaba en cola se descarta al entregar.

## Firma y repetición

Cabeceras: `X-Auth-Event-Id` (igual en cada reintento: **deduplicar por él**) y
`X-Auth-Signature: t=<segundos>,v1=<hex>[,v1=<hex>]` con `v1 = HMAC-SHA256(secreto, t + "." + cuerpo)`.
El receptor debe comprobar la firma y que `t` esté dentro de su ventana (p. ej. 5 min); `t` se
renueva en cada intento. Durante una rotación van **dos** firmas `v1` (secreto nuevo y anterior,
24 h): vale con que coincida una.

Ejemplo de verificación en el receptor (Java 17+; el cuerpo es el texto **tal como llegó**, antes
de interpretarlo como JSON). Lo mismo se comprueba en `UserEventSignatureExampleTest`.

```java
static boolean valid(String header, String body, String secret, long nowSeconds) throws Exception {
  long t = -1;
  var firmas = new java.util.ArrayList<String>();
  for (String part : header.split(",")) {
    String[] kv = part.trim().split("=", 2);
    if (kv.length != 2) return false;
    if (kv[0].equals("t")) t = Long.parseLong(kv[1]);
    else if (kv[0].equals("v1")) firmas.add(kv[1]);
  }
  if (t < 0 || Math.abs(nowSeconds - t) > 300) return false; // ventana de 5 min
  var mac = javax.crypto.Mac.getInstance("HmacSHA256");
  mac.init(new javax.crypto.spec.SecretKeySpec(
      secret.getBytes(java.nio.charset.StandardCharsets.UTF_8), "HmacSHA256"));
  byte[] esperada = mac.doFinal((t + "." + body).getBytes(java.nio.charset.StandardCharsets.UTF_8));
  for (String v1 : firmas) {
    byte[] recibida;
    try {
      recibida = java.util.HexFormat.of().parseHex(v1);
    } catch (IllegalArgumentException e) {
      continue;
    }
    if (java.security.MessageDigest.isEqual(esperada, recibida)) return true; // tiempo constante
  }
  return false;
}
```

Después de una firma válida, descartar el evento si su `X-Auth-Event-Id` ya se procesó.

## Entrega

Desde la outbox existente: al menos una vez, reintentos con espera para `408`, `429`, `5xx` y
errores de red; `2xx` = entregado; otro `4xx` = descartado. El cuerpo pendiente se borra al
terminar. Si se desactiva el webhook, los pendientes se descartan sin enviarse. Mismo
destino permitido que Back-Channel Logout: el origen debe estar en `oidc.backchannel.destinations`
(HTTPS, IP numérica autorizada, sin redirecciones).

## Configuración (superadministrador, con step-up)

```http
GET  /admin/apps/{appCode}/webhook
PUT  /admin/apps/{appCode}/webhook        {"enabled":true,"url":"https://…"}
POST /admin/apps/{appCode}/webhook/rotate-secret   → {"secret":"whsec_…","previousValidUntil":"…"}
```

El secreto se genera al activar, se guarda sellado (`SecretEnvelope`) y **solo se muestra una vez**:
la respuesta del `PUT` que lo crea lleva `secret` (el primero; después es `null`) y `rotate-secret`
devuelve el nuevo. Auditoría: `CONFIGURE_APP_WEBHOOK`, `ROTATE_APP_WEBHOOK_SECRET`.

## Portal

Aplicación → pestaña **Seguridad** (solo superadministrador): activar o apagar, URL de destino,
**Rotar secreto** y un aviso que muestra el secreto una sola vez hasta que se cierra. Las
escrituras piden la reautenticación habitual (step-up).
