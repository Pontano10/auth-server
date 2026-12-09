# Entradas de AFORIA

- **Origen (solo lectura):** `../aforia/docs/plan/tareas-auth-server.md`, versión revisada: `68f6721` · 30-11-2026.
- **Consumidor:** aplicación `AFORIA`, clientes `aforia-bff` (personas) y `aforia-maquina` (API de máquina). **Contacto/decide:** Cons.
- **Contexto:** plataforma de socios, entradas y control de acceso para entidades (clubes, asociaciones…). Primer club antes de febrero de 2027. Ya usa el servidor del VPS de pruebas (`https://aforia.construk.es`) con un alta adelantada por SQL.

| Id origen | Necesidad | Prioridad declarada | Bloquea allí | Estado aquí | Hoja de ruta / PR | Notas del contraste con el código |
|---|---|---|---|---|---|---|
| AF-1 | Documento importable de la aplicación `AFORIA`: BFF confidencial, cliente de máquina, roles y marca | Alta | S-03 (login) | **Entregada** (tanda 1) | [aforia.json](../../../config/apps/aforia.json) · [guía](../../TRANSFERENCIA_CONFIGURACION.md#documentos-de-aplicaciones-consumidoras) | **Solo configuración y prueba; sin código nuevo.** Todo el contrato que AFORIA ya usa existía: `client_secret_basic`, PKCE S256, `openid profile email`, `end_session_endpoint`, `acr`/`auth_time`, `acr_values` + `max_age=0`, token de acceso JWT (`at+jwt`) con `aud` `AFORIA` y roles `ROLE_AFORIA_<rol>` en `urn:construk:auth:authorization:v1`. `ConfigTransferApiTest` importa el documento en cada ejecución. Back-Channel Logout sin URI: AFORIA aún no lo atiende (su deuda); se añade cuando lo tenga. |
| AF-3 | Alta autoservicio de compradores y socios, con verificación de correo y vuelta a la compra | Alta | S-21 (compra con cuenta) | **Entregada** (tanda 1, por configuración) | P2.13 y P2.19 ya en `main` · [guía](../../REGISTRO_ABIERTO.md) | **Existía** (STARGOLD AS-1). El documento lo activa con el rol por defecto `PUBLICO`, que AFORIA no reconoce como rol de gestión (DA-44). La vuelta a la compra funciona en el mismo navegador durante 10 minutos; en otro navegador la persona entra con su contraseña. Sin CAPTCHA todavía (DA-06). |
| AF-9 | Dar y quitar roles de AFORIA por máquina o invitación, auditado y sin revelar si el correo tiene cuenta | Media | Alta de entidades sin pasar por el portal | **Entregada** (tandas 1 y 2) | P2.23 en `main` · P2.29 (tanda 2, DA-45) · [guía](../../ADMINISTRACION_POR_MAQUINAS.md) | `aforia-maquina` da y quita roles (`users.roles`) a personas de AFORIA e invita con rol a cualquier correo (`users.invite`), limitado a su aplicación y auditado. Con `"allowExisting": true` la respuesta es la misma tenga o no cuenta el correo; quien ya la tiene acepta el acceso desde el enlace del correo. «Solo roles de su ámbito» para el administrador de una entidad lo decide AFORIA: Auth Server no conoce las entidades. |
| AF-11 | Copia externa de AFORIA: que `respaldar.sh` incluya la base `aforia` y sus ficheros del VPS | Alta | Recuperar el VPS si se pierde el servidor | **Entregada** (2-12-2026) | este PR · [OPERATIONS](../../OPERATIONS.md#copias-de-seguridad-en-el-vps) | `db` vuelca `aforia` solo si la base existe en el servidor (opcional, `BASES_OPCIONALES`); `manifiesto` añade su último volcado y `~/aforia/despliegue/pruebas-vps/.env` y `compose.yaml`. Sin cambios en el servidor de identidad. |
| AF-10 | Rol `ROLE_AFORIA_CUMPLIMIENTO` asignable en la aplicación AFORIA (consulta de privacidad sin poder de gestión) | Media | S-35b (no bloquea) | **Entregada** (09-12-2026) | Orden por importancia, punto 4 | Rol `CUMPLIMIENTO` en `config/apps/aforia.json`, sin código nuevo (el token lo emite como `ROLE_AFORIA_CUMPLIMIENTO`). Prueba de importación en `ConfigTransferApiTest`. En el VPS: reimportar el documento o crear el rol en el portal (orden de Cons). Lo que ve ese rol dentro de AFORIA lo decide AFORIA (S-35b). |
| AF-2 | Marca por entidad en el login (logo, color, textos) dentro de una misma aplicación | Media | N-15, S-48 | Entregada 03-12, desplegada 06-12 | **P2.30** | Scope `brands.write`: AFORIA registra cada marca con sus dominios; el login la elige por el dominio de la `redirect_uri` ya validada, solo entre marcas de su aplicación (DA-49). Login y consentimiento; cierre de sesión y correo, con la marca de la aplicación. [Guía](../../MARCA_POR_APLICACION.md#marcas-de-entidad-p230). |
| AF-6 | Añadir y retirar por máquina las redirecciones de un cliente (dominio propio de cada entidad) | Media | S-48 (dominio propio) | Entregada 03-12, desplegada 06-12 | **P2.31** | Scope `clients.redirects`: solo HTTPS exacto con dominio, solo clientes de su aplicación, tope 50 por lista, nunca la última ni en clientes `pairwise`, auditado (DA-48). SDK: `MachineAdminClient.addRedirect/removeRedirect/getRedirects`. [Guía](../../ADMINISTRACION_POR_MAQUINAS.md#redirecciones-de-los-clientes-p231). |
| AF-4 | Inicio con Google y Apple para el público | Media | Conversión en compra | Aplazada (depende de Cons) | P2.9 | **Existe** la federación OIDC ([guía](../../FEDERACION.md)); el MFA externo no cuenta (decisión firme). Falta que Cons dé de alta AFORIA en Google y Apple y probarlo con el proveedor real. Apple exige comprobar su forma de autenticar al cliente antes de prometerlo. |
| AF-5 | Entrar sin contraseña con un código por correo | Media | Compradores ocasionales | Aplazada (decisión de Cons) | P2.6 | **Existe** ([guía](../../EMAIL_LOGIN.md)); se activa por aplicación. Falta que Cons decida activarlo en AFORIA. |
| AF-7 | Avisos a AFORIA de bloqueo, borrado y cambio de correo | Media | Coherencia de personas | **Existía** | P2.14/P2.18 en `main` · [guía](../../EVENTOS_DE_USUARIO.md) | Eventos firmados `user.blocked`, `user.unblocked`, `user.deleted`, `user.email_changed`, `user.email_verified` y `user.roles_changed`. Se activa en el portal cuando AFORIA tenga el receptor (el secreto se muestra una vez; no viaja en el documento). |
| AF-8 | Confirmar `acr` del paso adicional y vida de sesión para taquilla y puerta | Media | S-22, S-25 | **Respondida** (ver abajo) | [STEP_UP_PARA_CLIENTES.md](../../STEP_UP_PARA_CLIENTES.md) · [SESSION_SECURITY.md](../../SESSION_SECURITY.md) | Sin código. |

## AF-8: respuesta

- **Paso adicional:** pedir `acr_values=urn:construk:acr:mfa-email` con `max_age=0` (lo que AFORIA ya hace) y **comprobar en el backend** `acr` y `auth_time` del ID token; `acr_values` es solo una petición. Aceptar también `urn:construk:acr:mfa` (TOTP, passkey o tarjeta), que es más fuerte.
- **Sesión:** el token de acceso dura 5 minutos y AFORIA no pide `offline_access`, así que la duración real del turno la marca la sesión propia de AFORIA. Para dispositivos compartidos de taquilla y puerta: caducidad por inactividad corta en AFORIA, «cerrar turno» que llame al `end_session_endpoint` y, cuando AFORIA atienda Back-Channel Logout, cierre remoto. La vida de la sesión de Auth Server se ajusta por aplicación o cliente en el portal (Sesión), nunca por encima del tope del servidor.
- Un cliente aparte para taquilla y puerta (con MFA o sesión más corta) es posible sin código: se añade al documento cuando AFORIA lo pida.

## Reparto en tandas (un PR por tanda)

| Tanda | Contenido | Por qué junto | Riesgo | Depende de |
|---|---|---|---|---|
| 1 (este PR) | AF-1 + AF-3 + parte existente de AF-9 + respuestas AF-7 y AF-8 | Solo el documento oficial, su prueba y documentación | Bajo (sin código de servidor) | — |
| 2 | Resto de AF-9 (P2.29) | Invitaciones de máquina y página de invitación | Medio | — |
| 3 | AF-6 (P2.31) | Superficie nueva de la API de máquina | Alto | Antes de S-48 de AFORIA |
| 4 | AF-2 (P2.30) | Páginas de login y marca | Medio | Antes de S-48 de AFORIA |

## Avisos para AFORIA (los traslada Cons)

- **Roles:** en el token llegan como `ROLE_AFORIA_ADMINISTRADOR`, `_GESTION`, `_TESORERIA`, `_TAQUILLA`, `_PUERTA`, `_SEGURIDAD`, `_CONSULTA`, `_PLATAFORMA`, `_CUMPLIMIENTO` (AF-10, protección de datos y auditoría) y `_PUBLICO` (cuentas creadas por registro abierto). `PUBLICO` no debe dar ningún permiso de gestión.
- **Invitar sin revelar cuentas:** enviar siempre `"allowExisting": true` en `POST /provision/apps/AFORIA/invitations` y mostrar a quien invita el mismo mensaje («le hemos enviado un correo»).
- **API de máquina:** token con `client_credentials` y `resource=auth-server-machine:AFORIA`; scopes de `aforia-maquina`: `users.read`, `users.roles`, `users.invite`, `users.block`, `users.sessions.revoke` y `users.recovery`. No puede crear cuentas ni tocar el catálogo de roles.
- **En el VPS de pruebas** ya está aplicado (30-11-2026): rol `PUBLICO`, cliente de máquina, logo y **registro público abierto**. El punto de token es `/auth-server/token`.
- El documento admite las redirecciones de desarrollo (`http://localhost:4200`) y las del entorno de pruebas (`https://aforia.construk.es`) en el mismo cliente. Para producción se usará un cliente sin `localhost` (DA-44).

## Cierre de una entrada

- [x] AF-1 y AF-3: «Hecho cuando» cubierto por configuración y prueba de importación; el inicio de sesión real de AFORIA ya funciona en el VPS con el alta adelantada (evidencia de AFORIA, no de este repositorio)
- [x] Guía en `docs/` al día (sin capacidad nueva: el catálogo no cambia)
- [x] Prueba de acceso cruzado: `aforia-maquina` recibe `403` en otra aplicación
- [x] VPS de pruebas (30-11-2026, orden de Cons): rol `PUBLICO`, audiencia y cliente `aforia-maquina`, logo y registro abierto aplicados con SQL equivalente al documento (copia previa de la base en `~/copias/`); el secreto quedó en el `.env` de AFORIA del VPS. Comprobado allí: token de máquina `200` y `GET /provision/apps/AFORIA/roles` `200` con `PUBLICO`; `aforia-bff` sin cambios (no se añadieron las redirecciones de `localhost`)
- [x] AF-9 completa (P2.29): prueba con dos aplicaciones (los roles de la otra no se tocan)
- [x] AF-6 (P2.31), AF-2 (P2.30) — 03-12-2026, desplegadas en el VPS el 06-12-2026
