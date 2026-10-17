# Consumidor independiente de revocación

Fixture de SES-06: un proceso Node HTTP distinto de la JVM del OP y del worker Playwright, con `oauth4webapi` 3.8.8. No importa código del servidor, consulta sus repositorios ni comparte su caché. Descubre metadata/JWKS e introspecta por HTTP con un cliente confidencial y audiencia propios. Se inicia exclusivamente sobre loopback mediante IPC; no es un servicio desplegable ni la implementación de auth-rs-lib pendiente en SDK-01/02/03.

`../tests/consumer-revocation.spec.cjs` realiza el login y consentimiento en Chromium con PKCE y state, obtiene tokens reales y consume estas rutas:

| Ruta del consumidor | Política comprobada                                                                                                                                                                                               |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/local`            | JWT `at+jwt`, firma RS256, issuer, audiencia, fechas y permisos. No consulta estado de revocación en el OP                                                                                                        |
| `/online`           | Introspección por petición de access tokens OPAQUE/JWT. Sin caché positiva; un fallo de transporte deniega con 503                                                                                                |
| `/cached`           | Introspección con caché positiva de prueba de 20 s, acotada además por `exp`. El TTL cuenta desde el inicio de la consulta; una respuesta lenta no lo prolonga. Sin recuperación de entradas caducadas ante error |

Todas las rutas exigen el scope `profile` y `ROLE_CONSUMER_reader`. La prueba contrasta que roles GLOBAL no se incluyen en la instantánea de autorización de la audiencia de la API. ID tokens, refresh, firma incorrecta, audiencia/issuer/algoritmo ajenos y scopes insuficientes se rechazan.

El control de reloj y de fallos de transporte usa solo el canal IPC del padre de prueba; no existe endpoint HTTP de control. Los límites de TTL y tolerancia 0/60 s se comprueban de forma determinista con ese reloj. Otras dos pruebas usan reloj real y tokens de 3 s para verificar que una caché de 20 s no permite superar `exp`. La cota conservadora del perfil por defecto es 300 + 60 = 360 s desde emisión; tras una revocación concreta es el tiempo restante hasta `exp` más la tolerancia. La revocación online se comprueba después de recibir la confirmación de commit de la API de cierre.

La caché de claves públicas del validador es distinta de la caché de estado de un bearer. Su presencia no aporta conocimiento de una revocación. No se prueba aquí una caché de políticas/roles de auth-rs-lib, ni un servicio ya desplegado, TLS público o invalidación push. Las pruebas de ventana no sustituyen el RP independiente de OID-02 ni la certificación OIDC.

Reproducción desde auth-server:

```powershell
.\scripts\verify_browser.ps1 -NodeDirectory 'ruta/al/runtime/Node24'
```

El runner compila la fixture, inicia una base H2 efímera y ejecuta tanto las ocho regresiones existentes como la nueva matriz. Conserva JUnit/HTML y `target/e2e/consumer-observations.json`, sin incluir tokens en ese resumen. Los fallos pueden dejar trazas privadas de fixture bajo target. La dependencia del consumidor y el resto de paquetes E2E se incluyen en el audit npm del runner.

Referencias: [RFC 7009, sección 3](https://www.rfc-editor.org/rfc/rfc7009.html#section-3), [RFC 9068, sección 4](https://www.rfc-editor.org/rfc/rfc9068.html#section-4) y [validador oauth4webapi](https://github.com/panva/oauth4webapi/blob/main/docs/functions/validateJwtAccessToken.md).
