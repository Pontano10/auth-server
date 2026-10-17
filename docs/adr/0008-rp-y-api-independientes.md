# ADR 0008: interoperabilidad con RP y API independientes

Fecha: 2026-10-15. Estado: **aceptado**. Alcance: OID-02.

Se añade un RP servidor en Python que usa [Authlib OAuth2Session](https://docs.authlib.org/en/stable/oauth2/client/http/requests.html), el validador OpenID de Authlib y joserfc. La API externa usa oauth4webapi en Node. El OP, RP, API y conductor de navegador tienen cuatro procesos distintos, comprobados en las evidencias. Ninguno de los consumidores importa validadores, repositorios o entidades de auth-server.

## Fronteras

El OP conserva H2 efímera, claves RS256 nuevas y correo simulado. La fixture de OID-01 se amplía con un usuario lector, otro sin ese rol y callbacks de logout registrados. El RP recibe un archivo de registro separado, `rp.private.json`, que contiene sus clientes, issuer, callbacks y TLS de prueba. No recibe pepper, KEK, datos de conexión ni credenciales de usuarios del OP. La API recibe únicamente metadata de integración, audiencia/rol esperados y credenciales de introspección.

Los tokens del RP se custodian en memoria. El navegador recibe un identificador de sesión Secure/HttpOnly/SameSite=Lax; las operaciones POST requieren origen exacto y token CSRF. La prueba no convierte esta aplicación auxiliar en el BFF productivo del portal ni cierra BFF-01/04.

La comunicación de protocolo es HTTPS entre RP y OP, con confianza explícita en el certificado local. El receptor real de callback es el RP. La API de pruebas utiliza HTTP exclusivamente en loopback; su enlace con el OP es HTTPS y verifica el certificado. No se instala una CA en el sistema ni se desactiva globalmente TLS. En Chromium se limita la excepción al SPKI del certificado de prueba.

## Identidad y renovación

Authlib genera la petición de autorización y valida `state` al canjear el código. Se fija explícitamente el estado esperado en la sesión de OAuth2Session. El RP solicita PKCE S256 y nonce, valida firma/issuer/audiencia/expiración con las bibliotecas independientes y compara el `sub` de UserInfo con el del ID token. La restricción de audiencia también se configura explícitamente para rechazar una audiencia ajena acompañada de un `azp` plausible.

Se prueba el uso de `client_secret_basic`, `client_secret_post` y cliente público con S256. Tras refresh, el sujeto y el tiempo de autenticación original permanecen ligados a la sesión; se validan también los ID tokens renovados. Una respuesta de identidad inválida no establece ni conserva una sesión autenticada con esos tokens.

## Claves y fallos de red

Se calienta el caché de JWKS de Authlib mediante un login real. El conductor solicita por stdin al proceso de la fixture OP que rote la clave usando AdminKeyService. El refresh siguiente recibe un `kid` nuevo, fuerza la recuperación de JWKS y mantiene válida la firma antigua mientras su clave permanece publicada.

La retirada forzada de la clave antigua comprueba el rechazo con un JWKS recién recuperado. No es una recomendación para retirar claves antes de que caduquen los tokens. La política operativa de retención/rotación permanece en OPS-03. Tampoco se atribuye invalidación instantánea a consumidores que conservan claves en caché.

La API comprueba introspección de OPAQUE/JWT y validación JWT local, audiencia, tipo de token, scope y rol de aplicación. El modo local rechaza tokens opacos. La fixture de API no promete un caché productivo de JWKS: la aceptación de renovación de un caché previamente calentado se realiza en Authlib. El contrato de cachés de auth-rs-lib sigue en SDK-03.

Los fallos de transporte simulados causan una denegación o un 503, sin transformar respuestas inválidas en identidad válida. Las excepciones de protocolo se convierten en respuestas controladas y las evidencias públicas no contienen tokens ni URLs de callback con códigos.

## Pruebas adversariales

State y nonce se alteran en peticiones reales de autorización. Para aislar issuer, audiencia, expiración y sujeto frente a la comprobación de firma, un adaptador de prueba transforma respuestas HTTPS ya recibidas: firma las variantes con una clave exclusiva del inyector y sustituye el JWKS correspondiente. El validador recibe así una firma válida y debe rechazar el claim incorrecto. Esa clave no es una clave del OP, y los casos no afirman que auth-server haya emitido claims incorrectos.

La firma alterada se comprueba sin sustituir el JWKS legítimo. El sujeto se contrasta tanto entre ID token y UserInfo como durante refresh. Discovery con issuer ajeno también se rechaza antes de seguir sus endpoints.

Los controles del inyector y la lectura de credenciales de fixture existen solo en stdin/stdout privados entre procesos padre/hijo. No hay endpoint HTTP de control ni código productivo añadido para fabricar tokens.

## Logout y revocación

Se prueba [RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html) con generación de URL por Authlib, ID token hint, pantalla real de confirmación, CSRF del OP, callback registrado y state verificado por el RP.

Se mantiene el contrato aceptado en los ADR 0003/0006: el logout SSO ordinario conserva concesiones `offline_access` consentidas. La prueba exige que el navegador deje de entrar silenciosamente por SSO y que el refresh offline siga funcionando. Después se utiliza `/revoke` con el refresh vigente y se comprueba la denegación online y de renovaciones posteriores. No se confunden logout ordinario y revocación explícita del dispositivo/concesión.

## Aceptación y límites

`config/oidc/interop-cases.json` exige los 31 escenarios para cada formato y los tipos concretos de rechazo en los casos de identidad/estado manipulados. El recolector rechaza escenarios faltantes, duplicados, fallidos, motivos de rechazo incorrectos, versiones de validador ausentes, PIDs compartidos y ausencia de tráfico real de token/UserInfo/JWKS. Se requieren ambos formatos: 62 escenarios, además de las regresiones previas.

El lock Python fija diez paquetes y hashes de sus artefactos; se comprueba la coincidencia de versiones instaladas y se consulta OSV. Un servicio de análisis inaccesible no aprueba el control.

Esta aceptación es local y no constituye la suite oficial, certificación OIDC, despliegue público, pruebas HA, el BFF del portal ni la implementación productiva de los modos bearer de auth-rs-lib. OID-03 conserva los resultados oficiales y las correcciones de protocolo; OID-04 revalida el artefacto final.
