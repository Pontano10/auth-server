# Avance OID-02: RP servidor y API independientes

Fecha: **15 de octubre de 2026**. Estado: **OID-02 completada; suite oficial pendiente**.

El [ADR 0008](../adr/0008-rp-y-api-independientes.md) define el alcance, las fronteras de proceso y el significado de los casos adversariales. La [guía del RP](../../e2e/rp/README.md) permite reproducir la ejecución. Las [evidencias coordinadas](../audit/identity-action-oid02-results-2026-10-15.json) y la [matriz completa](../audit/identity-action-oid02-interop-2026-10-15.json) conservan los resultados sin tokens ni contraseñas.

## Implementación

- RP HTTPS en Python con Authlib 1.9.1 y joserfc 1.7.5; API de pruebas en otro proceso Node con oauth4webapi 3.8.8. El OP JVM, RP, API y conductor tienen PIDs distintos, comprobados en cada formato.
- Los consumidores utilizan Discovery, JWKS, token, UserInfo, revocación y logout por HTTP/HTTPS. No acceden a H2 ni importan entidades, repositorios o validadores de auth-server. El archivo del RP contiene solo su registro y TLS; no incluye pepper, KEK, conexión ni credenciales de usuarios del OP.
- Custodia de tokens en memoria del RP, cookie Secure/HttpOnly y protección de origen/CSRF para sus POST. `/me` no entrega tokens. Es una fixture de aceptación, no la implementación BFF del portal.
- Login con basic, post y cliente público S256; renovación con rotación y continuidad de sujeto/autenticación; UserInfo ligado al sujeto validado.
- Rotación real de claves RS256 mediante AdminKeyService, recuperación de JWKS ante un `kid` desconocido y comprobación del solapamiento de claves. Retirada de la anterior evaluada con un JWKS recién recuperado.
- API externa que valida audiencia, tipo de token, scope y rol. Introspección para ambos formatos y JWT local; el modo local rechaza tokens opacos.
- Matriz adversarial con state, nonce, issuer, audiencia —incluido un `azp` plausible—, firma, expiración, sujeto de identidad/UserInfo y cambio de sujeto en refresh. Los escenarios negativos exigen el rechazo concreto esperado; un fallo de setup o transporte no sirve como aprobado.
- Logout iniciado por el RP con generación de URL mediante Authlib, confirmación y CSRF reales del OP, callback registrado y validación de state en el RP. La revocación explícita se prueba después por `/revoke`.
- Diez dependencias Python fijadas con hashes, instalación en un venv local y auditoría OSV de las versiones instaladas. Sin cambios de dependencias ni código productivo de los tres proyectos.

El runner `verify_oidc_interop.ps1` crea dos entornos nuevos y exige **31 escenarios por formato**. Se integra en `verify_security.ps1 -Browser`, que pasa de 26 a 27 controles. El recolector rechaza matrices parciales, casos duplicados/fallidos, motivos de rechazo incorrectos, PIDs compartidos y ausencia de tráfico de token/UserInfo/JWKS.

## Verificación

| Control | Resultado |
| --- | --- |
| Runner coordinado completo | **27 controles aprobados** |
| Java `clean verify` | **346 pruebas**, 0 fallos/errores/omisiones |
| MariaDB efímera, esquema canónico y `validate` | **171 pruebas**, 0 fallos/errores/omisiones |
| Biblioteca | **16 pruebas aprobadas** |
| Portal unitario | **43 pruebas aprobadas** |
| Scripts y recolector | **20 pruebas aprobadas** |
| Validador RP independiente | **9 pruebas unitarias aprobadas** en la revisión final |
| Interoperabilidad OPAQUE/JWT | **31 + 31 escenarios aprobados**, sin omisiones |
| Chromium previo | **79 aprobadas**: 19 backend/consumidor, 32 portal simulado, 14 real OPAQUE y 14 real JWT |
| JaCoCo | **95,157% líneas / 90,359% ramas**, gates 90/90 sin nuevas exclusiones |
| SpotBugs/FindSecBugs | Análisis completo; **278 avisos, 0 P1**, gate aprobado |
| Dependencias y secretos | Gates OSV Maven/PyPI, npm completo/runtime y Gitleaks aprobados |

El runner completo se conserva en `.tmp/oid02-verified.log`. Después se reforzó la comprobación de los motivos de rechazo para impedir que un error de red o de preparación aprobase un caso negativo. Se repitieron únicamente el control OIDC afectado y sus pruebas de scripts: `.tmp/oid02-interop-final.log` y `.tmp/oid02-script-tests-final.log`. La ejecución final conserva los 62 escenarios y añade la novena prueba del RP, que comprueba state antes de llamar al token endpoint. El recolector verifica las matrices finales, las evidencias previas del runner y sus hashes de fuentes actuales.

La comparación con el inventario de OID-01 no detecta cambios en fuentes productivas ni cambios en auth-rs-lib o portal-admin. Sus verificaciones sí se han repetido como parte del runner coordinado. Las fixtures test-only se mantienen fuera del JAR del servidor.

## Interpretación de los resultados

Los primeros intentos corrigieron dos expectativas de la propia prueba: tras refresh se comprueba el access token vigente, y el logout SSO ordinario conserva las concesiones offline según el contrato ya aceptado. No se modificaron políticas del producto para aprobar. Tras el logout, se exige que falle el SSO silencioso y funcione la renovación offline; la revocación posterior debe denegar introspección y refresh.

Los claims adversariales con firma válida utilizan la clave del inyector y un JWKS de prueba sustituido antes de la validación independiente. Esos escenarios aíslan la comprobación del claim; no afirman que el OP haya emitido un token incorrecto. La clave privada de firma del OP no se comparte. Las alteraciones de state/nonce también se verifican con peticiones reales.

La retirada forzada de una clave antigua no establece una política de retención operativa. Los cachés que mantienen claves o validan JWT localmente conservan sus ventanas; OPS-03 y SDK-03 mantienen su aceptación específica. Tampoco se presenta el RP auxiliar como BFF productivo ni la API de fixture como implementación de auth-rs-lib.

## Estado y siguiente incremento

El [backlog](../plan/identity-action-backlog-2026-10-15.json) queda con **10 tareas completadas, 1 en curso y 38 pendientes**. El siguiente incremento es **OID-03**, ejecución de las pruebas oficiales, corrección de desviaciones y coherencia de capacidades anunciadas. Entre sus puntos ya identificados permanece la revocación de tokens derivados de un código reutilizado.

**BAS-03 sigue en curso** por la ejecución en la forja real y **G1 continúa abierta**. No se ejecutaron la suite/certificación oficial, staging público ni varias instancias. No hubo despliegue, publicación, correo real, cambios en bases no efímeras ni alteración del trabajo previo del usuario.
