# Experiencia y aceptación de recuperación

REC-05 cierra los flujos de [correo](EMAIL_VERIFICATION.md), [contraseña](PASSWORD_RECOVERY.md)
y [factores](FACTOR_RECOVERY.md). La [aceptación del incremento](history/PLAN_ACCION_AVANCE_REC05_2026-10-16.md)
identifica las fuentes y las pruebas. Estos contratos son funciones del producto; no añaden grants
OIDC ni cambian las capacidades publicadas en Discovery.

## Resultados y errores

| Situación                                                          | Comportamiento                                                                                                   |
| ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| Solicitud pública de contraseña                                    | Mensaje genérico, tanto si existe una cuenta recuperable como si no; la cola resuelve la cuenta                  |
| Contraseña rechazada por política o historial                      | El servidor conserva la prueba válida; el formulario borra secretos y anuncia el error                           |
| Credencial inválida, agotada, caducada o sustituida                | Mensaje común; no identifica la cuenta ni su estado                                                              |
| HTTP 403 de protección del formulario                              | Se ofrece recargar; no se vuelve a enviar el cuerpo automáticamente                                              |
| HTTP 429 del formulario                                            | Se explica la espera de al menos un minuto del límite por origen; no se programa un reenvío                      |
| HTTP 403 con `error=reauthentication_required` en API de identidad | El portal pide reautenticación; no lo presenta como falta de permisos ni confunde un refresh con prueba reciente |
| Otro 403 administrativo                                            | Se conserva el rechazo; no se rebajan permisos ni se aprueba otra solicitud                                      |
| Red interrumpida o HTTP 5xx                                        | Resultado no confirmado: comprobar el estado antes de repetir. Una respuesta perdida no demuestra rollback       |

El código `reauthentication_required` pertenece a la API de identidad. No se usa como error OAuth
del endpoint de autorización ni como un nuevo nivel ACR. Se conserva HTTP 403 y no se publican
causas, tokens ni datos de la persistencia en su respuesta.

La mejora JavaScript del formulario de contraseña usa POST con CSRF y cuerpo URL-encoded.
Solo presenta el resultado tras una respuesta válida dentro de su contexto y origen. Un error
HTTP o de red no se transforma en una aprobación. La alternativa HTML mantiene los POST del
servidor; los mensajes de recuperación ante errores de transporte requieren JavaScript.

## Teclado, mensajes y datos sensibles

- Los mensajes de progreso y éxito usan `status`. Los errores estáticos y de la vista de
  factores usan `alert` y reciben foco; el perfil anuncia sus errores de correo con `alert`.
  Los campos de contraseña y respaldo se relacionan con las instrucciones mediante etiquetas
  y descripciones. El temporizador MFA no interrumpe al lector cada segundo.
- Un respaldo rechazado abre su alternativa y explica las opciones. El bloqueo deshabilita
  ambos envíos MFA. Un reto caducado deshabilita ese reto; permite un respaldo vigente.
- El formulario borra credencial y contraseñas al enviar, salir y volver a la página. Si sale
  durante una petición, cancela su espera y descarta respuestas antiguas; cancelar la espera
  del navegador no cancela necesariamente una transacción ya confirmada en el servidor.
- El portal mueve el foco a los respaldos/tarjeta de una sola entrega. Escape, cierre, cambio
  de identidad, destrucción y salida eliminan los secretos de la vista. No se escriben en
  localStorage, sessionStorage ni URLs. Cerrar la tarjeta propia limpia la sesión local revocada.
- Una aprobación intentada pierde su revisión previa incluso si no llega respuesta. Es necesario
  consultar otra vez antes de intentar aprobar. Salir de la página también invalida esa revisión.
- La tarjeta del formulario puede crecer con su contenido en móvil. El atributo `hidden` conserva
  su efecto con los estilos de botones, y los nombres de marca largos pueden partirse en líneas.

Estas comprobaciones no constituyen una auditoría completa ni certificación de accesibilidad.

## Matriz de aceptación

| Riesgo o necesidad                                | Pruebas y frontera                                                                                                                                                                                    |
| ------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Caducidad, doble uso y cambio de correo/identidad | `PasswordRecoveryTest`, `EmailVerificationTest`, `FactorRecoveryTest`: HTTP, versiones, epochs, propósito y consumo persistido                                                                        |
| Bloqueo y carreras                                | Consumo único, cuotas, regeneración y aprobación concurrentes; repetidos contra PostgreSQL. Chromium comprueba reto caducado y respaldo rechazado                                                            |
| Fallo SMTP                                        | `IdentityNotificationTest` y `PasswordRecoveryTest`: rechazo, reintento, plazo inmutable, borrado del sobre y contraseña sin cambios; SMTP simulado                                                   |
| Error sin mutar identidades o grants ajenos       | Pruebas de política/confirmación, pruebas de credencial, cambio de dirección y revocación; aislamiento OPAQUE/JWT y navegador ajeno                                                                   |
| Pérdida de respuesta, foco y secretos             | `recovery-ux.spec.cjs`, `factor-recovery.component.spec.ts`, casos UX de `tests/e2e/specs/portal/auth.spec.ts`; errores de transporte inyectados expresamente                                         |
| Contexto y marca configurables                    | Los dos flujos positivos de `password-recovery.spec.cjs`, con Spring real en `/identidad/recuperacion` y marca de prueba; el primero también usa viewport móvil. Conservan MFA y revocan credenciales |

La prueba adicional de contexto usa `AUTH_E2E_CONTEXT` y `AUTH_E2E_BRAND` únicamente en el
launcher de test `BrowserE2eServer`, con su base efímera y adaptador SMTP simulado. Después de
compilar clases de test y generar `apps/auth-server/target/e2e-classpath.txt`, ejecutar
desde la raíz con el workspace compartido y un puerto libre:

```powershell
$env:AUTH_MONO_E2E_PROFILE = 'browser-fixture'
$env:AUTH_E2E_CONTEXT = '/identidad/recuperacion'
$env:AUTH_E2E_BRAND = 'Marca de prueba'
$env:AUTH_E2E_PORT = '18881'
npm run --workspace @construk/auth-e2e test -- --project=browser-fixture browser-fixture/password-recovery.spec.cjs
```

La configuración de producción sigue siendo `server.servlet.context-path` y el recurso
`assets/branding.json` del despliegue.

## Límites que conservan su tarea

El buzón real, proxy/staging, forja CI, operación y HA mantienen sus aceptaciones. Un chequeo de
transporte inyectado no prueba recepción SMTP ni una caída real de la base de datos. Dos cuentas
administradoras no acreditan dos personas independientes. REC-05 no añadió passkeys; MFA-02 integra posteriormente su [flujo propio](WEBAUTHN.md).
El step-up por acción y su aceptación ampliada conservan MFA-03/04. Las ventanas JWT/caché siguen documentadas.
