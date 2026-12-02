# Portal de administración: rediseño y vistas con datos reales

Propuesta del 26 de octubre de 2026 para la fase R1 de la [hoja de ruta](HOJA_DE_RUTA.md). Pide Cons: vistas de calidad que usen toda la información real del servidor, nuevas vistas útiles para quien gestiona el portal y un rediseño inspirado en ConsBonela Gestión. Este documento fija el qué y el orden; cada punto se entrega en su propio PR.

## 1. Punto de partida

- Portal Angular 22 con CSS propio (sin Angular Material), servido en `/auth-server/portal-admin/`. Pantallas: Panel, Aplicaciones, Usuarios, Seguridad global, Auditoría, Resumen y Notificaciones, y autoservicio.
- Tres pantallas usan datos simulados: Resumen, historial de logins por usuario y Notificaciones.
- Gestión (referencia visual): lateral azul marino con grupos de navegación, barra superior con selector de contexto y paleta de comandos, página «Inicio» con tarjetas de indicadores que enlazan al detalle, estados con color de significado constante (ok, aviso, peligro, info, neutro), tipografía Inter, esquinas de 6 px y sombras suaves.

## 2. Qué datos reales hay ya en el servidor

| Dato | Tabla | Útil para |
| --- | --- | --- |
| Intentos de contraseña, MFA, reenvío y desbloqueo con resultado y motivo (180 días) | `oidc_auth_login_event` | Resumen, historial por usuario, detección de abuso |
| Logins correctos por usuario y aplicación (`device_id`, versión de app) | `oidc_auth_success_login` | Actividad, último acceso, dispositivos |
| Sesiones del OP, bindings por cliente, concesiones y familias de refresh | `oidc_op_session`, `oidc_op_client_binding`, `oidc_authorization_grant`, `oidc_token_family` | Sesiones abiertas, tokens vivos, cierres |
| Auditoría append-only (1 año) | `audit_log` | Cambios, quién hizo qué |
| Cola de eventos, Back-Channel Logout y notificaciones | `identity_outbox`, `identity_notification` | Entregas, errores, reintentos |
| Claves de firma con fechas de rotación | `oidc_key` | Estado de claves y próxima retirada |
| Límites de uso | `auth_rate_limit_bucket` | Bloqueos por abuso |
| Passkeys, tarjetas de coordenadas, consentimientos | `oidc_passkey`, `oidc_coordinate_card`, `oidc_consent` | Cobertura de MFA |

**Lo que no existe y hay que decidir:** los eventos guardan solo `ip_hash` y `ua_hash`, nunca la IP ni el navegador. La maqueta actual enseña «IP y navegador», pero eso no se puede mostrar con datos reales. Propuesta (compatible con ASVS L2): guardar al crear el evento la **familia de navegador y sistema** (por ejemplo «Firefox · Windows»), sin IP en claro, y usar el hash de IP solo para decir «red ya conocida / nueva». Es un cambio pequeño de esquema; se hace en el PR del historial de logins.

## 3. Vistas

Cada vista indica su fuente y su permiso. Un administrador de aplicación solo ve datos de su aplicación; el superadmin ve todo.

### 3.1. Sustituyen a las simuladas

1. **Resumen (inicio).** Indicadores del día con comparación con el periodo anterior: logins correctos y fallidos, cuentas bloqueadas, usuarios activos, sesiones abiertas, tokens emitidos, reutilización de refresh, limitaciones por abuso. Gráfico de actividad por hora/día y lista «requiere atención» (claves por retirar, entregas fallidas, picos de fallos). Cada indicador enlaza a su detalle.
2. **Historial de accesos del usuario** (en la ficha de usuario). Últimos accesos y fallos con fecha, resultado, motivo, factor, aplicación, navegador/sistema y si la red era conocida. Filtros por resultado y rango.
3. **Entregas de logout (Notificaciones).** Estado por aplicación y destino (entregada, pendiente, fallida), intentos, último error y botón de reintento para superadmin.

### 3.2. Nuevas

4. **Sesiones y dispositivos (global).** Quién tiene sesión abierta, desde cuándo, en qué aplicaciones, con cierre individual y masivo (ya existe la operación; falta la vista global).
5. **Salud de la seguridad.** Cobertura de MFA y passkeys por aplicación, cuentas sin factor, cuentas inactivas, contraseñas que cumplen la política, claves de firma y cifrado con su calendario de rotación y la cola de eventos. Es la vista que alimenta la evidencia de ASVS L2.
6. **Clientes y consumidores.** Por cliente: último uso, tokens emitidos, scopes y audiencias, errores de autenticación del cliente, caducidad de secretos y claves. Aquí se ve la actividad de gestión como consumidor.
7. **Alertas y cola de eventos.** Eventos pendientes, fallidos y antiguos, con el motivo del error, y el estado de las alertas de Prometheus ya definidas.
8. **Auditoría mejorada.** La actual, con filtros guardados, exportación y vínculo desde cada elemento a su historial.

## 4. Ingeniería de datos

- **Un único módulo de lectura** (`/admin/insights/...`) que agrega con SQL sobre las tablas anteriores: series por hora y por día con `date_trunc`, conteos con `FILTER` y ventanas comparables (hoy frente a ayer, 7 frente a 7 días anteriores).
- **Sin tablas nuevas de agregados al principio.** Con los índices existentes y los volúmenes de pruebas basta; si una consulta supera su presupuesto (p95 < 300 ms), se añade un índice o una tabla de resumen horaria mantenida por el job de retención.
- **Permisos y alcance** resueltos en el servicio, no en el portal: administrador de aplicación limitado a su aplicación, superadmin global; pruebas negativas por endpoint.
- **Sin datos personales de más:** identificadores y hashes, nunca IP en claro, correos ni secretos; los textos de error se limitan a códigos.
- **Contrato estable:** DTO versionados, paginación por cursor en listas largas y ventana máxima de consulta (180 días, igual que la retención).
- **Pruebas:** integración con PostgreSQL para cada agregación, y e2e del portal sin datos simulados.

## 5. Rediseño visual

Objetivo: parecerse a Gestión sin perder la identidad del portal.

- **Sistema de diseño:** pasar los colores y espaciados a tokens (`--cg-*`) con los mismos estados semánticos que Gestión, tema claro con soporte de tema oscuro, contraste AA y foco visible.
- **Estructura:** lateral oscuro con grupos (Inicio, Identidad, Seguridad, Operación, Auditoría), barra superior con buscador y paleta de comandos (ya existe, Ctrl+K), migas de pan y selector de aplicación.
- **Componentes comunes:** tarjeta de indicador, tabla con filtros y estado vacío, gráfico de barras/línea accesible (SVG propio, sin dependencias), insignias de estado, diálogo de confirmación, pestañas enlazables.
- **Tipografía:** Inter empaquetada, como en Gestión (hoy IBM Plex).
- **Accesibilidad:** navegación por teclado completa, etiquetas y roles, resumen textual de cada gráfico.
- **Entrega incremental:** primero tokens y shell, luego cada pantalla al migrarla. La app sigue usable en cada PR.

## 6. Orden de entrega

1. Tokens y shell nuevo (sin cambiar datos).
2. Resumen real: `insights` de actividad + indicadores + gráfico.
3. Historial de accesos del usuario real (incluye el campo de navegador/sistema).
4. Entregas de logout reales.
5. Sesiones y dispositivos, y salud de la seguridad.
6. Clientes y consumidores, y alertas.
7. Pulido: Auditoría mejorada, vacíos, errores, rendimiento y accesibilidad; retirada del código simulado y de los avisos «Datos simulados».

Cada paso termina con CI en verde, despliegue en auth.construk.es y revisión de Cons sobre la pantalla real.

## 7. Modo y temas (16/11/2026)

El color del portal sale solo de las variables de `apps/portal-admin/src/styles.css`. `ThemeService` (`core/theme.service.ts`) escribe `data-mode` (`light`/`dark`; «Auto» sigue al sistema) y `data-theme` (`construk`, `mar`, `granado`, `grafito`) en `<html>`, y `public/theme-init.js` hace lo mismo antes del primer pintado: es un fichero y no un script en línea porque la CSP solo admite `'self'`. La elección se guarda en `localStorage` (`portal.mode`, `portal.theme`), no en la cuenta. Para añadir un tema: su bloque claro y oscuro en `styles.css`, su entrada en `THEMES` y su muestra en `theme-picker.component.ts`. Las pantallas alojadas (login, MFA, invitación…) siguen el modo del sistema y no usan estos temas.

## 8. Vistas separadas y herencia visible (26/11/2026)

Pidió Cons un portal menos «de juguete»: formularios que no se apilen junto a las listas y una relación clara entre los niveles de configuración. Decisión de Cons: **cada entidad tiene su propia página con dirección, y las altas rápidas van en diálogos**.

**Navegación**

- Lateral agrupado en Gestión (Apps, Usuarios, Grupos), Configuración (Seguridad, Cómo se aplica, Proveedores), Actividad y Cuenta.
- **Aplicaciones:** la lista ya no se sustituye por un formulario. «Nueva aplicación» y «Exportar o importar» abren un diálogo; al crear se entra en la ficha. Nombre, descripción, formato del token y borrado (con confirmación escribiendo el código) pasan a la pestaña **Ajustes** de la ficha (`?tab=settings`). Los enlaces antiguos `?edit=new` y `?edit=<código>` siguen funcionando.
- **Ficha de aplicación:** pestañas como enlaces (`?tab=`) con subrayado; la pestaña Seguridad tiene navegación lateral por apartados (`?section=session|limits|asvs|registration|webhook`): Sesión, Bloqueos y MFA, Nivel ASVS, Registro abierto y Avisos.
- **Cliente:** página propia (`/app/apps/<código>?client=<id>`) con sus apartados General, Autenticación, Tokens, Permisos, Seguridad y Grupos y consentimiento (`&section=`), y un enlace para volver a los clientes de la aplicación.
- **Grupos:** lista con «Nuevo grupo» en diálogo y ficha propia en `/app/groups/<id>` (miembros, roles heredados, atributos y aplicación propietaria).
- **Usuarios:** «Invitar por correo» en un diálogo en vez de un panel bajo la lista.
- Diálogos con `<dialog>` nativo (`app-dialog`): foco atrapado, Esc, cierre al pulsar fuera y sin desplazar la página de fondo.

**Herencia visible**

- Junto a cada valor efectivo, una etiqueta dice de dónde sale: **Definido aquí**, **Heredado de Global/Aplicación/Cliente** o **Limitado por el tope global** (`app-scope-source`).
- En la parte alta de Seguridad (global, aplicación y cliente) y en los atributos de grupo, una franja muestra la cadena de niveles con el actual resaltado y la regla en una frase (`app-scope-ladder`).
- Los límites de la aplicación y del cliente se editan en una tabla «Ajuste · nivel superior · este nivel · se aplica». En la aplicación se elige entre «Usar los valores globales» y «Personalizar para esta aplicación» (la sustitución de la aplicación es completa, como en el servidor).
- Nueva página **Cómo se aplica** (`/app/configuration`, superadmin): los cinco niveles, una matriz de quién decide cada ajuste y un simulador que, eligiendo aplicación, cliente, grupo y persona, muestra el valor que se aplica, el de cada nivel y el que gana. Solo lee: el servidor sigue siendo la autoridad y los cálculos del portal (`pages/configuration/effective-config.ts`) se limitan a poner al lado lo que define cada nivel.

La precedencia es la de siempre: límites, MFA y sesión **cliente > aplicación > global** con topes globales ([LIMITES_POR_AMBITO.md](LIMITES_POR_AMBITO.md)); atributos **usuario > grupo activo > cliente > valor por defecto de la aplicación** ([ATRIBUTOS_E_INVITACIONES.md](ATRIBUTOS_E_INVITACIONES.md)); grupos complementarios salvo scope `group:<slug>` ([GRUPOS.md](GRUPOS.md)). El MFA lo puede pedir además la propia persona, y basta con que lo pida un nivel.

## 9. Cabecera, menú de cuenta y Seguridad del usuario (02/12/2026)

- Barra superior a lo ancho: logo, buscador (Ctrl K) a su derecha, y a la derecha el selector de modo y colores y el **menú de la cuenta** con el nombre (Mi perfil, Mis sesiones, Cerrar sesión). Las migas de pan van justo debajo, encima del contenido. En móvil el menú lateral se abre con un botón.
- Ficha de usuario: el superadministrador edita nombre, cargo, teléfono, idioma y zona horaria (la foto solo la cambia su dueño). La pestaña **Seguridad** se rehace con un resumen (cuenta, verificación en dos pasos, correo, bloqueos), contraseña, recuperación de factores, tarjeta de coordenadas, bloqueos por aplicación y actividad.
- Foto o iniciales de la persona en la barra superior, en su perfil y en las tarjetas del login. El superadministrador también puede cambiar la foto desde la ficha.
- Buscador (Ctrl K) con páginas, aplicaciones, grupos y usuarios.
- Todas las fechas del portal se muestran en la zona horaria que la persona eligió en sus datos (la del navegador si no eligió ninguna). El portal sigue en español; el idioma elegido se aplica a los correos (ver abajo).
- Aviso antes de que caduque la sesión y nombre editable de cada sesión de navegador ([SESSION_SECURITY.md](SESSION_SECURITY.md)).
- Correos a una persona con cuenta (códigos, recuperación y avisos de seguridad): en el idioma de sus datos (español o inglés; sin elegir, como antes) y con las fechas en su zona horaria (UTC si no eligió ninguna).
- El portal reintenta hasta 3 veces la comprobación de sesión ante un fallo de red o 5xx al recargar (Ctrl+F5), en lugar de tratarlo como sesión cerrada.
