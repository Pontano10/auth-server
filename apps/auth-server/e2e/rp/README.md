# RP servidor independiente de pruebas

`server.py` ejecuta un RP HTTPS en otro proceso. `provider.py` usa Authlib 1.9.1 y joserfc 1.8.0 para OAuth/OIDC y firma; la API de prueba utiliza oauth4webapi 3.8.8 en un tercer proceso, separado del OP Java. No se importan validadores ni entidades del servidor.

El runner crea clientes, usuarios y claves exclusivamente en una H2 efímera. `rp.private.json` entrega al RP solo su registro y TLS de prueba. Access/refresh tokens se guardan en memoria; nunca se devuelven en `/me`, cookies ni endpoints públicos. El control adversarial está limitado a las tuberías privadas de los procesos.

Desde la raíz de auth-server, con Python 3.11+, JDK 21 y Node 24.21.0:

```powershell
.\scripts\verify_oidc_interop.ps1 `
  -NodeDirectory 'C:/ruta/node-v24.21.0-win-x64'
```

El script instala los paquetes fijados por `requirements.lock` en `.tmp/oidc-rp-python`, exige sus hashes, consulta OSV, ejecuta las pruebas unitarias del validador y prepara dos entornos HTTPS nuevos. Ejecuta OPAQUE y JWT secuencialmente y exige los 31 escenarios de cada formato.

La aceptación agregada se escribe en `target/e2e/oidc-interop.json`. Los resultados individuales y los logs privados quedan en `.tmp/oidc-interop-<formato>-<id>/`. No se reutiliza un informe anterior para aprobar un arranque fallido. `scripts/verify_security.ps1 -Browser` incluye este control.

Los fallos de claims válidamente firmados usan la clave del inyector, con un JWKS sustituido antes de la validación. No son tokens incorrectos emitidos por auth-server. State y nonce también se contrastan alterando solicitudes reales. Las pruebas de rotación fuerzan la recuperación de JWKS al recibir un `kid` nuevo; la retirada se evalúa con claves recién recuperadas.

El logout ordinario cierra SSO y la sesión RP, conservando la concesión offline según el contrato del proyecto. La revocación posterior usa `/revoke` y debe invalidar tanto la consulta online como la renovación. Este RP es una herramienta de aceptación, no un BFF listo para desplegar.

Las pruebas no ejecutan la suite oficial ni certifican el producto. El [ADR 0008](../../docs/adr/0008-rp-y-api-independientes.md) explica los contratos, la inyección y sus límites; el [perfil preparado](../../docs/OIDC_CONFORMANCE.md) sigue vigente.
# Back-Channel Logout

El fixture recibe POST de formulario en `/backchannel-logout/{client_id}`. Valida la firma
RS256 con joserfc y las claims del perfil `logout+jwt` de errata set 1, incluido `exp`.
Busca sesiones por issuer/cliente/sid/sub, borra sus credenciales y acepta duplicados de
`jti` con HTTP 200. El endpoint no necesita cookie ni CSRF de navegador: exige el token firmado.
La IPC privada permite observar tokens y simular un 503; estos controles no existen en HTTP.

