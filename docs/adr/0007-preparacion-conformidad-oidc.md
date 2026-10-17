# ADR 0007: preparación de conformidad OIDC

Fecha: 2026-10-15. Estado: **aceptado**. Alcance: OID-01.

Se seleccionan **Basic OP** y **Config OP** como objetivos oficiales de `construk-code-v1`. La [guía de OpenID Foundation](https://openid.net/certification/connect_op_testing/) distingue Basic para el flujo de código y Config para la publicación de configuración. El registro estático permite probar este alcance sin incorporar registro dinámico ni los flujos implicit/hybrid. El nombre del perfil interno sigue sin ser una certificación.

## Contrato de preparación

Se versionan el [perfil y catálogo](../../config/oidc/conformance-profile.json), la [plantilla de configuración](../../config/oidc/suite-config.template.json) y el [lock de la suite](../../config/oidc/conformance-suite.lock.json). Se fija la revisión `bc8674283d8f78f5b8e7e5a9348eb4d44e1a49c9` del repositorio oficial. Se inventarían los 38 módulos declarados en Basic y el módulo de Config antes de aplicar las variantes de la suite. Se comprueban hashes de 41 archivos fuente, normalizando CRLF a LF.

La clasificación cubre los 39 módulos una sola vez mediante 23 grupos de requisitos. Incluye referencias normativas, evidencia local relacionada, alcance opcional y resultados que deberán revisarse. El catálogo no contiene resultados oficiales inventados ni excluye módulos para obtener un resultado favorable. En particular, las clases de prueba de firma por defecto y de ID token sin firma son inaplicables con `static_client`; la firma RS256 se valida también en el recorrido normal y con el consumidor independiente.

## Entorno aislado

Se entrega un laboratorio HTTPS en loopback, con base H2 efímera propia, correo simulado, claves de firma RS256 nuevas y cuatro clientes por ejecución. Su bootstrap vive exclusivamente en `src/test`, fuera del artefacto de producción. No se leen bases, usuarios ni credenciales reales.

Los tres clientes confidenciales permiten los casos Basic sin PKCE: principal y secundario para Basic, y uno dedicado al uso de `client_secret_post` desde la suite. Un cuarto cliente público exige PKCE S256. Es una configuración de clientes de prueba que el producto ya permite; no cambia la política del resto de clientes. El modelo actual no restringe por cliente el método basic/post: el campo `method` del manifiesto indica cómo lo utilizará la prueba.

Todos los secretos se generan de nuevo bajo un directorio nuevo de `.tmp/`, excluido de Git. El certificado TLS de dos días se confía explícitamente para ese proceso, sin instalarlo en Windows. El smoke usa un receptor HTTPS de callback local y un validador independiente; ese receptor no es la suite oficial. El origen de la suite se añade expresamente a la configuración del laboratorio para permitir los redirects de formularios bajo la CSP existente.

El laboratorio es un entorno de preparación local. El staging público, su certificado público y la conectividad desde la suite alojada no se despliegan con esta tarea; conservan su aceptación operativa en OPS-01. Una suite ejecutada nativamente en el mismo host puede alcanzar el issuer de loopback. Una suite en otro host/contenedor necesita un issuer alcanzable y confianza TLS propia; cambiar la URL del JSON no resuelve esa conectividad.

## Límites y decisiones posteriores

- El catálogo diferencia obligaciones de Core, capacidades anunciadas, requisitos adicionales de OAuth y extensiones del producto. No hace obligatorio todo lo que aparece en un plan de pruebas.
- El envío de bearer por cuerpo en UserInfo es opcional. El módulo oficial produce un aviso ante su rechazo; se conserva el transporte por cabecera. No se amplía la superficie de entrada para eliminar ese aviso.
- `none`, `address`, `phone`, objetos de petición y negociación de claims siguen sin anunciarse como soportados. La propia suite determina las omisiones por variante/capacidad y se conserva su motivo.
- Ignorar hints de UI/idioma/ACR cumple el soporte mínimo exigido por Core 15.1, pero no acredita traducción de UI ni haber alcanzado un ACR concreto.
- La revisión estática detecta que el reuso de código se rechaza, pero no revoca los tokens derivados. El módulo oficial de reuso tras 30 s comprueba esa recomendación con un aviso. OID-03 debe reproducirla y resolverla sin permitir que un intento desde otro cliente revoque concesiones ajenas.
- OID-02 cubre interoperabilidad más amplia que este smoke; OID-03 recoge las ejecuciones oficiales y sus correcciones; OID-04 revalida la entrega final. Ningún resultado de preparación acredita certificación, ASVS, HA ni aceptación de despliegue.

Procedimiento: [guía reproducible](../OIDC_CONFORMANCE.md).
