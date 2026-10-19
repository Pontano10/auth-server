# Avance REC-02: verificación del correo vigente

Fecha: **16 de octubre de 2026**. Estado: **REC-02 completada; 28 controles finales aprobados**.

El [ADR 0012](../adr/0012-verificacion-del-correo-actual.md) fija el contrato y la
[guía de verificación](../EMAIL_VERIFICATION.md) explica API, portal, límites y operación.
El [análisis OIDC actualizado](OIDC_ANALISIS_2026-10-16.md) compara estándar y extensiones.

## Cambios

- El usuario conserva versión de correo, fecha y versión de la prueba aceptada. Cambiar la
  dirección elimina esa prueba, incluso al volver a la dirección anterior. Ni altas ni Basic
  pueden fabricar `email_verified`. UserInfo/introspección reflejan el estado con scope `email`.
- API de propietario para consultar, solicitar/reenviar y confirmar; el superadmin puede editar
  la dirección, pero no confirmar la posesión por otra persona. El usuario ordinario puede
  gestionar su dirección sin adquirir permisos de administración.
- Código de ocho dígitos, diez minutos absolutos, cinco intentos y consumo único bajo bloqueo.
  Los intentos fallidos se confirman antes de devolver HTTP 400. Cupos persistentes de treinta
  segundos entre envíos y cinco por hora, sin reinicio al cambiar de dirección.
- `EMAIL_VERIFY` tiene propósito independiente de MFA y vincula id, versión, epoch y destinatario.
  Comparte consumo de credenciales y outbox cifrada; cada entrega revalida elegibilidad. Reenviar
  verificación no cancela un reto MFA independiente. Aceptación SMTP no equivale a verificación.
- Solicitud y cambio exigen autenticación humana de los últimos cinco minutos y OP activo,
  consultados en el grant persistido. Refresh, concesión offline o código sin evidencia web no
  sustituyen esa prueba. Se maneja la autoridad cuyo nombre puede ser nulo sin lanzar excepción.
- Cambio centralizado de dirección: validación, unicidad, cancelación de retos y revocación común
  de sesiones, códigos, grants y familias. Basic conserva el correo existente; modificarlo requiere
  la API de identidad. El resto del aprovisionamiento permanece disponible.
- Portal: estado/fecha, solicitud/reenvío, confirmación, nueva dirección y reautenticación explícita
  con `prompt=login&max_age=0`. Valida `auth_time` respecto al inicio de la solicitud para permitir
  el tiempo de login/consentimiento. Código e identificador quedan solo en memoria del componente;
  el código se elimina después de cada intento y la dirección propia nueva cierra la sesión local.
- Se comparte la construcción de perfiles entre las vías administrativas y se retiran comprobaciones
  duplicadas del cambio de correo. Auditoría por identificador, sin dirección, código ni payload.
  El esquema canónico se actualiza para instalación nueva; no se generan migraciones legacy.

## Validación

Las [evidencias coordinadas](../audit/identity-action-rec02-results-2026-10-16.json),
los [resultados oficiales locales](../audit/identity-action-rec02-official-2026-10-16.json) y el
[contraste de fuentes](../audit/identity-action-rec02-changes-2026-10-16.json) identifican la pasada aceptada.

| Control | Resultado |
| --- | --- |
| Runner completo | **28 controles aprobados**, `verification_passed=true`, informes completos |
| Java `clean verify` | **460 pruebas**, 0 fallos, errores u omisiones |
| MariaDB efímera, esquema canónico con `validate` | **248 pruebas**, 0 fallos, errores u omisiones |
| Nuevas regresiones Java | **40**: 19 de integración/persistencia y 21 de autenticación reciente; las 19 primeras se repiten en MariaDB |
| Scripts / biblioteca / portal unitario / RP Python | **24 / 16 / 49 / 14 aprobadas** |
| Interoperabilidad independiente | **70 escenarios**, 35 + 35 OPAQUE/JWT |
| Chromium | **83 aprobadas**: 19 backend/consumidor, 34 portal simulado y 15 + 15 portal real; exclusiones por modo explícitas |
| Suite oficial local Basic/Config | **72 módulos**: 48 `PASSED`, 8 `WARNING`, 8 `REVIEW`, 8 `SKIPPED`; 0 fallos |
| JaCoCo | **96,082% líneas / 90,990% ramas**, gates 90/90 sin nuevas exclusiones |
| SpotBugs/FindSecBugs | Análisis completo, **268 avisos: 0 P1, 87 P2 y 181 P3**, sin nuevas exclusiones |
| Dependencias y secretos | OSV Maven/PyPI, npm completo y runtime, y Gitleaks en tres repositorios aprobados |

Los cuatro avisos estáticos adicionales frente a REC-01 corresponden a la detección de los
cuatro endpoints nuevos (`SPRING_ENDPOINT`, P3). La posible desreferencia nueva ya no aparece;
los demás avisos existentes mantienen su revisión pendiente y no se presentan como corregidos.


Las regresiones nuevas cubren propietario/admin, consumo único, dos confirmaciones simultáneas,
solicitudes concurrentes, confirmación frente a cambio de dirección, reenvío, caducidad, propósito,
versión, cuota, intentos persistidos pese a HTTP 400, recencia, refresh, offline y OPAQUE/JWT.
El transporte se simula; las pruebas de Chromium contra servidor real cubren solicitud, código
rechazado y reautenticación. La confirmación visual exitosa usa una API simulada, y el consumo
real se comprueba con MockMvc sobre H2 y MariaDB.

## Trazabilidad

La primera regresión devuelve 404 antes de crear el endpoint. Las iteraciones intermedias se
conservan en `.tmp/rec02-*.log` y no se presentan como aceptación final. Se actualizan fixtures
que antes modificaban correos mediante un bearer sin evidencia persistida. El análisis estático
localizó la posible desreferencia de `GrantedAuthority.getAuthority()`: se corrige y se reproduce
con una autoridad sin representación textual. MariaDB detectó dos fixtures que escribían
`Timestamp` en la zona local mientras Hibernate usa UTC; pasan a `LocalDateTime` explícito UTC,
para comprobar caducidad y ventana horaria reales en ambos motores. Las 40 regresiones del
incremento pasan también en la comprobación focalizada con MariaDB.

La pasada aceptada es `.tmp/rec02-verified-accepted.log`, desde `clean`, con los 28 controles
aprobados. Los intentos anteriores conservan sus resultados y no aportan cobertura a esta
pasada. El archivo privado `.tmp/rec02-delivery-2026-10-16/` conserva log, checks e informes.
El inventario final coteja **456 fuentes**: **6 nuevas, 27 modificadas y ninguna eliminada**
frente a REC-01. La biblioteca permanece sin cambios. No se modificaron fuentes de ejecución
después de esta pasada; las ediciones posteriores corresponden a documentación y evidencias.

## Límites y siguiente incremento

No se ha probado un buzón SMTP real ni se ha solicitado certificación OpenID. Permanecen los
avisos y revisiones visuales de Basic/Config. Un JWT validado solo localmente conserva su ventana
hasta expirar; la revocación inmediata exige introspección y considerar sus cachés. SMTP puede
entregar un mensaje ya aceptado aunque su código haya dejado de ser válido.

La verificación del correo no demuestra identidad civil, no es MFA resistente al phishing y no
se exige para el login actual. El step-up por acción sigue en MFA-03. El plan queda en **14 completadas, 1 en curso y 34 pendientes**. REC-03 continúa con
recuperación segura de contraseña. BAS-03/G1 conservan la ejecución pendiente en la forja real;
HA, BFF, SDK final, retención y aceptación de despliegue mantienen sus propias tareas.
