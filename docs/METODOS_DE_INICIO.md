# Métodos de inicio de sesión

Decide qué formas de entrar ofrece la pantalla de inicio de sesión y cuál muestra primero, en tres niveles: **global**, **aplicación** y **cliente**. Cada valor se hereda del nivel superior salvo que el nivel lo cambie (cliente > aplicación > global), igual que la política de MFA y los límites por ámbito.

No hay métodos nuevos: se eligen entre los que ya existen (decisión de Cons, 2026-11-27).

| Método | Identificador | Disponible cuando |
|---|---|---|
| Usuario y contraseña | `PASSWORD` | Siempre |
| Llave de acceso (passkey) | `PASSKEY` | El servidor tiene activadas las llaves y el inicio sin contraseña. Desde otro dispositivo, el propio navegador muestra un QR. |
| Código por correo | `EMAIL_CODE` | Siempre (factor débil: nunca para administradores) |
| Proveedor externo | `IDP:<slug>` | El proveedor existe y está activado en **Proveedores**. Nunca para administradores. |

## Dónde se configura

- **Portal → Seguridad global → Métodos de inicio**: valores para todas las aplicaciones.
- **Aplicación → Seguridad → Métodos de inicio**: la aplicación hereda lo global salvo lo que cambie.
- **Aplicación → Clientes → cliente → Seguridad → Métodos de inicio**: el cliente hereda de su aplicación.

Cada fila muestra el valor elegido en ese nivel (heredar, activar o no ofrecer), el valor en uso y de dónde viene. El método por defecto se elige aparte y tiene que estar activado. «Volver a heredar todo» borra la configuración propia de una aplicación o cliente.

Solo un superadministrador puede cambiarlo, y cada cambio pide verificación reciente (step-up) y queda auditado (`LOGIN_METHODS_SET`, `LOGIN_METHODS_CLEARED`).

Al borrar un cliente o una aplicación se borran también sus ajustes propios de métodos de inicio, política MFA, correo (como inicio y como segundo paso) y sesión (`SCOPE_SETTINGS_CLEARED` en la auditoría): un cliente nuevo con el mismo identificador empieza heredando.

API: `GET|PUT|DELETE /admin/superadmin/login-methods?scope=global|app|client&code=…`, con cuerpo `{"methods": {"EMAIL_CODE": true, "PASSWORD": false}, "defaultMethod": "EMAIL_CODE"}`. Un método que no aparece en `methods` se hereda.

## Valores por defecto

Sin configuración, el comportamiento es el de siempre: contraseña y llave de acceso (si el servidor la ofrece) activadas; el código por correo sigue el interruptor global de siempre; los proveedores externos, solo en las aplicaciones a las que se habían asignado en **Proveedores**. Un cambio sí se nota aun sin configuración (hito del 28-11): una sesión abierta con un método que la segunda aplicación no acepta (un proveedor asignado solo a otra aplicación, o el código por correo activado solo en otra) ya no se reutiliza en ella; una renovación silenciosa (`prompt=none`) recibe entonces `login_required` y la aplicación debe iniciar el login normal.

## Reglas que aplica el servidor

- La pantalla solo presenta: el servidor **rechaza** el método que el cliente no ofrece (formulario de contraseña con `error=method`, llave de acceso y código por correo con 404, proveedor no ofrecido).
- Si la sesión del navegador se abrió con un método que el cliente no acepta, el inicio único no se reutiliza y vuelve a pedirse el inicio de sesión.
- No se guarda una configuración que deje sin ningún método al nivel editado ni a ninguno de los clientes que dependen de él.
- El cliente del portal (`bff.portal-admin.client-id`) conserva siempre la contraseña o la llave de acceso: los administradores no pueden entrar por correo ni con un proveedor externo.
- `GET /login/methods?transaction_id=…` dice a la pantalla qué ofrecer; sin transacción válida no revela nada y nunca se guarda en caché.

## Compatibilidad

- El código por correo sigue guardándose donde siempre (`oidc_global_security_policy.email_login_enabled` y `oidc_email_login_override`), y los proveedores activados en una aplicación siguen en `oidc_idp_app`. El resto vive en `oidc_login_method_policy` (migración `2026-12-01_metodos_de_inicio.sql`). Volver a la versión anterior (`volver`) deja todo como estaba.
- Novedad: una aplicación o un cliente pueden **activar** el código por correo aunque el valor global esté apagado (antes solo podían apagarlo). Ver `docs/plan/decisiones-por-defecto.md`.
- Los endpoints antiguos de excepciones de correo siguen funcionando.

## Integración con ASVS y transferencia

Los métodos de inicio por ámbito están integrados en #224. El cálculo ASVS los lee desde P1.4-A (el código por correo como método de inicio incumple 6.3.6). La selección completa y el método predeterminado de cada ámbito viajan al exportar e importar desde P2.26 ([guía](TRANSFERENCIA_CONFIGURACION.md#política-mfa-y-métodos-de-inicio-p226)); un proveedor activado que no exista en el destino invalida la vista previa. El rechazo del MFA externo se mantiene aunque se ofrezca un proveedor como método de inicio; son decisiones distintas.
