# Multigrupo: un grupo activo por sesión y cambio sin volver a entrar (P2.22)

Caso típico: una aplicación donde cada cliente tiene su propio pool o esquema de base de datos. Cada cliente es un **grupo** («Diputación de Cádiz», código `dipu-cadiz`) con un atributo de la aplicación (`pool = dipu_cadiz`). Una persona puede estar en varios grupos y trabajar con uno cada vez, cambiando de uno a otro sin volver a escribir la contraseña.

**Apagado por defecto.** Un cliente sin configurar sigue como antes (modo «Todos los grupos»).

## Configuración (una vez)

1. En la aplicación, define el atributo que identifica el pool (Aplicaciones › Atributos), por ejemplo `pool`, de tipo texto.
2. Crea los grupos (Grupos) y, en cada uno, fija el valor del atributo de tu aplicación (`dipu_cadiz`, `ayto_jerez`…). Añade a las personas a sus grupos. También lo puede hacer el propio backend de la aplicación con la [API de máquina](ADMINISTRACION_POR_MAQUINAS.md#grupos-p223) si el grupo es suyo.
3. En el cliente (Aplicaciones › Clientes › Seguridad › **Multigrupo**), elige el modo y permite el scope `attributes`.

| Modo | Qué pasa |
| --- | --- |
| **Todos los grupos** (`ALL`, por defecto) | El token lleva todos los grupos de la persona y sus roles se suman. `group:<código>` solo si ese scope exacto está permitido en el cliente. Es el comportamiento anterior. |
| **Cambiar en la aplicación** (`SWITCH`) | La aplicación puede pedir `group:<código>` al entrar o al renovar el token, para cualquier grupo **al que pertenezca la persona**, sin darlo de alta en el cliente. Sin `group:`, el token lleva todos los grupos. |
| **Elegir al entrar** (`CHOOSE`) | Como `SWITCH` y, si la persona tiene varios grupos y la petición no nombra ninguno, el login le muestra un selector. Con un solo grupo se elige solo. |

En exportar/importar la configuración el cliente lleva `groupMode` (`SWITCH` o `CHOOSE`; ausente = sin cambios).

## Uso desde la aplicación

**Al entrar.** Pide `openid attributes` (y `offline_access` si renuevas). Con `CHOOSE`, la persona elige el grupo en el login; con `SWITCH`, puedes pedirlo tú con `group:<código>`. El token lleva el grupo activo en su `scope` y en el claim de grupos:

```json
"scope": "openid offline_access attributes group:dipu-cadiz",
"urn:construk:auth:groups:v1": [
  { "slug": "dipu-cadiz", "name": "Diputación de Cádiz", "attributes": { "pool": "dipu_cadiz" } }
]
```

Con un grupo activo, `roles` y el claim de autorización solo suman los roles heredados de **ese** grupo (más los asignados directamente a la persona), y el claim de atributos resuelve usuario > grupo activo > cliente > aplicación.

Desde Java, `VerifiedBearer.activeGroupDetails()` del SDK ([auth-rs-lib](../libs/auth-rs-lib/README.md#multigrupo)) devuelve el grupo activo y sus atributos.

**Para mostrar la lista de grupos** entre los que cambiar, la aplicación tiene dos opciones: pedir un token sin `group:` (lleva todos) o leerlos por la API de máquina (`groups.read`).

**Cambiar de grupo sin volver a entrar.** Renueva el token pidiendo el otro grupo:

```http
POST /token
grant_type=refresh_token&refresh_token=…&scope=openid offline_access attributes group:ayto-jerez
```

- Solo se acepta un grupo al que la persona pertenezca **en ese momento** y que esté activo; si no, `invalid_scope`.
- Un único `group:` por petición. El resto del scope no puede ampliar lo concedido al entrar.
- Una renovación sin `scope` conserva el grupo activo. Si la persona ya no está en ese grupo, la renovación falla con `invalid_scope` y la aplicación debe volver a iniciar el acceso (el selector aparecerá de nuevo).
- El [intercambio de tokens](TOKEN_EXCHANGE.md) conserva el grupo activo: no sirve para quitarlo ni para cambiarlo (`invalid_scope`); para cambiar, renueva.
- El selector del login muestra el nombre de cada grupo; el código solo aparece para distinguir dos grupos con el mismo nombre.
- Cada cambio queda auditado (`SWITCH_ACTIVE_GROUP`); la elección en el login, como `CHOOSE_ACTIVE_GROUP`.

`prompt=none` con `CHOOSE` y varios grupos sin elección devuelve `interaction_required`: en renovaciones silenciosas, nombra el grupo con `group:<código>`.

## Seguridad

- **En los atributos van referencias, nunca credenciales.** Guarda `pool = dipu_cadiz`; el usuario y la contraseña de cada base de datos viven en la configuración o el gestor de secretos de la aplicación. El token pasa por el navegador, los registros y las herramientas de depuración.
- **La aplicación elige el pool a partir del token validado**, nunca de un parámetro que mande el navegador. Así nadie salta a la base de datos de otro cliente cambiando una URL.
- La pertenencia se comprueba en el servidor al emitir cada token (login, canje del código y renovación). Quitar a alguien de un grupo surte efecto en su siguiente renovación; un JWT ya emitido dura hasta su `exp` (300 s por defecto).
- El consentimiento es de la aplicación, no del grupo: cambiar de grupo no vuelve a pedirlo.
- STRIDE: suplantación de grupo → pertenencia comprobada en servidor; manipulación del selector → solo grupos propios y CSRF; repudio → auditoría de elección y cambio; fuga de datos → solo códigos y nombres de los grupos de la propia persona, y atributos solo de la aplicación del token; denegación → sin coste nuevo relevante (una consulta por emisión); elevación → con grupo activo los roles heredados se restringen a ese grupo.

## Qué no hace

- No aísla cuentas entre organizaciones: la cuenta sigue siendo única en todo el servidor (ver [Grupos](GRUPOS.md)).
- No guarda secretos de conexión ni los entrega a la aplicación.
