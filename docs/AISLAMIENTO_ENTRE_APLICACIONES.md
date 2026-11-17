# Aislamiento entre aplicaciones de una misma instalación

Nota de decisión pedida por STARGOLD (AS-7, su decisión A8): qué comparte una persona entre las aplicaciones que usan **la misma instalación** de Auth Server (por ejemplo, Gestión y el marketplace) y cuándo conviene una instalación propia. Describe el comportamiento actual; no añade ninguna capacidad. Relacionado con P3.3 de la [hoja de ruta](HOJA_DE_RUTA.md).

## Qué se comparte y qué no

| Elemento | Ámbito | Consecuencia |
|---|---|---|
| Cuenta (usuario, correo) | Instalación | Una persona es la misma en todas las aplicaciones. Decisión firme: una sola contraseña por usuario. |
| Contraseña, su fortaleza e historial | Instalación | Cambiarla en una aplicación la cambia en todas. |
| Factores (correo, TOTP, passkeys, códigos de respaldo) | Instalación | Se dan de alta una vez. |
| Sesión del navegador en el servidor (SSO) | Instalación | Quien ya entró en una aplicación puede entrar en otra sin volver a escribir la contraseña, salvo que esa aplicación exija autenticación nueva o más fuerte. |
| Bloqueo por intentos fallidos | Por cliente, con un bloqueo global de cuenta por encima | Un ataque de contraseñas contra una aplicación puede acabar bloqueando la cuenta para todas. |
| Bloqueo o baja administrativa de la cuenta | Instalación | Afecta a todas las aplicaciones. |
| Roles y permisos | Aplicación | Tener cuenta no da acceso: sin rol en una aplicación no hay permisos en ella. |
| Consentimientos | Cliente | Se piden y se revocan por separado. |
| Intentos, bloqueo, caducidad y MFA obligatorio | Cliente > aplicación > global | Cada aplicación puede ser más estricta, dentro de los topes globales ([LIMITES_POR_AMBITO.md](LIMITES_POR_AMBITO.md)). |
| Duración e inactividad de sesión | Cliente > aplicación > global | Una aplicación puede exigir sesiones más cortas ([SESSION_SECURITY.md](SESSION_SECURITY.md)). |
| Marca del login, atributos personalizados y grupos | Aplicación | No se mezclan. |
| Identificador de la persona (`sub`) | Configurable por cliente (público o *pairwise*) | Con *pairwise*, dos aplicaciones no pueden correlacionar a la misma persona por el `sub`. |
| Administradores | Global o por aplicación | Un administrador de aplicación solo ve lo suyo; el superadministrador global lo ve todo ([PERMISOS_ADMINISTRADORES.md](PERMISOS_ADMINISTRADORES.md)). |
| Claves de firma, auditoría, base de datos y disponibilidad | Instalación | Una caída, una restauración o un incidente afecta a todas a la vez. |

## Riesgos de compartir instalación

1. **Radio de impacto.** Un fallo del servidor, una clave comprometida o un error de un superadministrador alcanza a todas las aplicaciones.
2. **Sesión única.** Una sesión abierta en una aplicación de menor exigencia sirve de base para otra. Se mitiga pidiendo step-up en las operaciones sensibles ([STEP_UP_PARA_CLIENTES.md](STEP_UP_PARA_CLIENTES.md)) y con límites de sesión propios.
3. **Bloqueo cruzado.** El abuso contra el login de una aplicación abierta al público puede bloquear cuentas que también usa otra.
4. **Población mezclada.** Clientes externos de un marketplace conviven en el mismo directorio que el personal interno de otras aplicaciones; un registro abierto (P2.13) aumentaría esa superficie.
5. **Ritmo operativo común.** Actualizaciones, ventanas de parada y objetivos de recuperación son los mismos para todos.

## Recomendación

- **Por defecto, misma instalación** mientras las aplicaciones sean del mismo titular, compartan en buena parte a las mismas personas y acepten los mismos objetivos de disponibilidad. Con estas condiciones: MFA obligatorio en los clientes de administración, step-up en operaciones sensibles, `sub` *pairwise* si las aplicaciones no deben correlacionar usuarios y límites de sesión propios.
- **Instalación propia** cuando se cumpla alguna de estas: registro abierto al público con una población mucho mayor que la interna; exigencia contractual o regulatoria de separar datos o claves; objetivos de disponibilidad distintos; o titulares distintos.

Para STARGOLD: empezar en la instalación compartida es razonable durante el desarrollo y el alta por invitación. Conviene **revisar la decisión antes del lanzamiento con registro abierto** (P2.13) y antes del escalón de alta disponibilidad (P2.12), que son los dos momentos en que cambian la población y la exigencia operativa. La decisión es de los socios de STARGOLD y de Cons.
