# OpenID Connect: revisión después de las correcciones — 8 de octubre de 2026

**Revisión posterior:** la [auditoría ampliada del mismo día](OIDC_DEEP_REVIEW_2026-10-08.md) reproduce nuevos defectos de login y parsing, y amplía las comprobaciones del portal y del runner. Este documento conserva el alcance y los resultados de la ejecución anterior.

## Dictamen y alcance

Se han corregido los cuatro defectos de servidor S1–S4 de la revisión anterior y el problema de continuidad del nonce C2. La implementación actual del RP es `C:/Dev/Proyectos/Release/portal-admin`, que sustituye a `e3-front`: usa `oauth4webapi`, Discovery y tokens solo en memoria. El antiguo C1, asociado a restaurar tokens persistidos, no aplica a este diseño. Se ha corregido y probado en su lugar la interoperabilidad real del portal con refresh sin ID token nuevo, incluso si el ID token anterior ha caducado.

La revisión final no deja un defecto reproducido pendiente en los escenarios examinados del perfil **Authorization Code + PKCE S256, clientes preconfigurados y response mode query**. Esto es evidencia de compatibilidad del perfil probado; no es certificación OpenID ni una medición porcentual de todos los requisitos del protocolo. La suite oficial, un RP externo completo y el despliegue público siguen fuera de esta ejecución.

Se revisa el árbol de trabajo local con sus cambios existentes. La validación emplea H2, MariaDB efímera, correo simulado, Chromium y una fixture OIDC con JWT RS256 realmente firmados y JWKS de prueba. No se ha aplicado una migración a producción. No se ha cambiado `e3-front`. `auth-rs-lib` se ha inspeccionado y probado en su estado actual, sin cambios de implementación en esta actualización.

## Hallazgos anteriores y resultado

| Hallazgo | Corrección o diferencia de la implementación vigente | Evidencia |
| --- | --- | --- |
| S1: falta `grant_type` | HTTP 400 JSON `invalid_request`; un grant desconocido sigue siendo `unsupported_grant_type` | Regresión normal de `OidcComplianceTest` |
| S2: falta `response_type` y errores de parsing | GET y POST comparten parser y política de callback. Error con state solo a cliente/redirect inequívocamente validados; redirect o cliente ambiguos fallan localmente | Regresiones con campos ausentes, max_age inválido y parámetros duplicados |
| S3: `response_mode` ignorado | Discovery anuncia `query`. Modos no admitidos o ambiguos: HTTP 400 vacío, sin code, Location ni error OAuth | Tests GET/POST y Discovery |
| S4: `id_token_hint` ignorado | Verifica firma, issuer, audiencia, tipo de JWT y claims. La identidad debe corresponder a la sesión antes del código. Usuario distinto con `none`: `login_required`; con interacción: reautenticar, sin bucle si vuelve a entrar otro usuario | Hints correctos, expirados, de otro cliente/issuer/usuario, falsificados y access token |
| C1: restauración del antiguo e3-front | El portal actual no guarda tokens ni restaura sesión desde storage. Refresh sin ID token conserva la evidencia anterior y no compara su at_hash con el access token nuevo | Chromium: token anterior expirado, token nuevo opaco y sin tokens persistidos |
| C2: nonce de refresh inconsistente | Se conserva una copia independiente de los claims de autenticación inicial. Una renovación que omite nonce no borra ese binding para renovaciones posteriores | JWT firmados: nonce original aceptado; nonce distinto rechazado tras un refresh sin nonce |
| Duplicidad de provisioning | Una sola fuente: `OidcProperties`, inyectada en el servicio | Suite de autorización de provisioning |
| Enrutado duplicado de autorización | Retirado `OidcAuthorizeEntryPoint` y matcher autenticado redundante. El controlador decide interacción después de validar los parámetros | Suite de flujos de seguridad |
| Endpoints reconstruidos por el RP | Discovery admite rutas distintas dentro de origen y prefijo confiables, sin exigir revocación/logout. Conserva query estática en autorización y logout | Chromium: rutas alternativas, raíz del issuer, parámetros tenant y rechazo de origen ajeno |
| Marca/prefijos fijos | Páginas del OP relativas al contexto, `assets/branding.json`; portal con `portal-config.js` y prefijo derivado de base href | Flujos de navegador, tests de configuración y marca en ejecución |
| Formato de token solo por API | Selectores en el portal para aplicación y cliente, con opción de herencia | Persistencia y lectura contra auth-server real |

En la revisión final también se corrigieron dos detalles: el callback de error conserva exactamente un state único aunque sea demasiado largo para una concesión, y el RP conserva parámetros de query publicados por Discovery. Hay regresiones para ambos.

## Igualdades con el estándar

| Área | Comportamiento observado | Comparación |
| --- | --- | --- |
| Autorización y código | `openid`, code, redirects registrados exactos, binding cliente/redirect/usuario y PKCE S256 | Coincide con el perfil elegido; GET y form POST usan las mismas reglas |
| Identidad | ID token JWT firmado, issuer, subject, audiencia del cliente, tiempos, nonce inicial y at_hash | El RP verifica firma, issuer, audiencia, caducidad, hash y UserInfo del mismo subject |
| Interacción | `none`, `login`, `consent`, `select_account`, `max_age`, evidencia `auth_time` y `amr`, identidad del hint | Los gates preceden al código; no se simula autenticación a partir de un hint |
| Discovery y JWKS | Endpoints, capacidades, code, query, S256, subjects public y claves públicas | La metadata y las pruebas reflejan el perfil implementado |
| UserInfo | GET/POST bearer, subject común y claims por scope | Un token inválido recibe 401 y challenge `invalid_token` |
| Refresh | Scope efectivo validado, rotación, autenticación original conservada; ID token nuevo opcional para el RP | Se verifican sub/issuer/aud y nonce/auth_time cuando aparecen en el nuevo ID token |
| Autenticación de cliente | Basic/post para confidenciales; sin secreto para públicos con PKCE | Separada de la sesión del usuario |
| Gestión OAuth | Revocación e introspección autorizadas; un ID token o refresh no sirve como bearer | Endpoints OAuth complementarios a OIDC |
| Cierre de sesión | RP-Initiated Logout, hint validado, redirect registrado, confirmación y CSRF | Perfil de logout implementado; el portal sigue el endpoint publicado |

Las referencias son [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html), [errores de autorización](https://openid.net/specs/openid-connect-core-1_0.html#AuthError), [refresh §12.2](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse), [Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html), [OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749.html) y [RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html). El perfil Code + S256 y la rotación para públicos se contrastan con [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html).

## Diferencias y ampliaciones válidas

| Función | Estado | Interpretación |
| --- | --- | --- |
| Registro de clientes | API administrativa; sin Dynamic Client Registration | Elección para el ecosistema controlado. Discovery no implica registro dinámico |
| Response types y modes | Code/query; sin Implicit, Hybrid, fragment o form_post | Perfil explícito; el rechazo ya no oculta una modalidad que no se implementa |
| `request`, `request_uri`, `claims` | Capacidades desactivadas; request y request_uri tienen errores explícitos | Extensiones no implementadas; no se descarga una URL proporcionada por el cliente |
| Locales/display/ACR | Tolerados sin traducir interfaz ni negociar ACR; login_hint no se usa | Cumple la tolerancia mínima examinada. No promete nivel ACR ni personalización completa de la interacción |
| Firma y privacidad | Algoritmo global de clave activa; subject public | Sin negociación de firma por cliente, pairwise, JWE ni UserInfo firmado |
| Recursos | Audiencia registrada, un recurso por token y códigos internos | Extensión restringida; no se presenta como RFC 8707 completo ni selección multirrecurso |
| Logout distribuido | RP-Initiated Logout, sin front/back channel ni sid distribuido | No cierra todas las sesiones de RPs ni invalida de inmediato JWT validados localmente |
| Clientes nativos | URI privada y loopback con matching exacto | No cubre el puerto variable de loopback del perfil completo de RFC 8252 |
| Grants y protección del poseedor | Sin client_credentials, PAR/JAR, private_key_jwt, DPoP ni mTLS | Funciones para ampliar según necesidades; no errores obligatorios del login web Code elegido |
| Hints expirados | Autorización: evidencia anterior firmada; logout: ventana de un día ligada a sesión | Políticas del producto, siempre sin sustituir los gates de acceso |
| RP administrativo | Endpoints restringidos a mismo origen/prefijo; rotación obligatoria | Política deliberada de confianza y seguridad. No es un RP universal para cualquier OP/layout |
| Sesión del RP | Solo memoria; storage para transacción PKCE breve y avisos | Recarga requiere reentrada SSO. Mejora de exposición del producto, fuera de Core |

Los access tokens JWT usan `at+jwt` y claims del [perfil RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html); el alcance validado aquí no acredita conformidad exhaustiva con ese RFC. La introspección HTTP está restringida a access tokens y consumidores confidenciales autorizados; no expone refresh a cualquier cliente.

## Qué conservar y qué sobra

Conviene conservar MFA por correo/coordenadas, contraseña e historial, bloqueo, consentimiento, digests de credenciales, cifrado de claves privadas, auditoría, aislamiento por aplicación, APIs administrativas y las políticas de `auth-rs-lib`. Aportan seguridad y funciones del producto antes o después del intercambio OIDC. Los permisos se obtienen en `/admin/me`; el ID token representa identidad y no necesita duplicar las autoridades de administración.

La extensión de roles/scopes en access tokens permanece bajo `construk_authz_v1`; los customizers no pueden sustituir claims protegidos. La prioridad del formato es **cliente → aplicación → global**; ID tokens siempre firmados y refresh siempre opaco. El cambio se aplica a nuevas emisiones, incluido refresh, sin reescribir los tokens existentes. Introspección consulta estado y revocación; un consumidor que verifica JWT localmente mantiene su instantánea hasta expirar o hasta incorporar otro mecanismo.

Se han retirado las duplicidades operativas de routing y configuración citadas arriba. Se conservan los overloads internos usados por pruebas/controladores y el alias de último `PreAuthContext`: los consumidores de contraseña y resolución de cliente todavía lo utilizan. Es una referencia al contexto, no otra implementación de autenticación. La compatibilidad queda limitada: cuando hay varios gates, una petición sin transaction_id no puede completar uno ambiguo. El cache del login inicial conserva una continuación; no hay independencia completa de logins iniciales simultáneos en varias pestañas.

Las sesiones y límites por IP siguen siendo locales. Las familias y claves tienen coordinación en MariaDB, pero un despliegue horizontal necesita afinidad/almacenamiento compartido y límites globales en el proxy. La guía documenta ese perfil y su futura validación; no se ha incorporado una infraestructura compartida sin disponer del despliegue objetivo.

## Flexibilidad segura y siguientes ampliaciones

La flexibilidad disponible está en formato y TTLs de token, clientes/scopes/audiencias registrados, contraseña/MFA, provisioning, claims adicionales protegidos, marca y configuración del portal. Los significados de parámetros, errores, identity binding y gates se mantienen estables.

Para ampliar el producto, priorizar según su uso: ACR ligado a factores realmente completados y login_hint/locales; logout distribuido si hay varios RPs; PAR y autenticación asimétrica para clientes de mayor exigencia; DPoP/mTLS si se necesitan credenciales ligadas al poseedor. Pairwise puede aportar privacidad. Ninguna de esas funciones se anuncia como implementada en esta actualización.

La siguiente validación de conformidad es la [suite oficial del perfil](https://openid.net/certification/), seguida de un RP externo y de TLS/proxy/cookies/operación multiinstancia cuando corresponda. El motor sigue siendo propio: migrar a Spring Authorization Server es una decisión de mantenimiento y exigiría preservar gates, persistencia, bloqueo y rotación ya probados.

## Verificación final

| Comprobación de esta actualización | Resultado |
| --- | --- |
| Maven verify + perfil security-audit + SpotBugs | 247 pruebas, 0 fallos/errores; compilación, empaquetado y SBOM de 98 componentes |
| JaCoCo | 94.900 % líneas / 90.578 % ramas; mínimos 90 % conservados |
| SpotBugs revisado contra baseline | 272 avisos reportados; 0 nuevos de prioridad alta pendientes. No son 272 vulnerabilidades confirmadas |
| MariaDB 11.8 aislada | 101 pruebas, 0 fallos/errores; esquema y repetición de migración aditiva |
| auth-rs-lib | 16 pruebas, 0 fallos/errores |
| Portal: Vitest | 29 pruebas, 11 archivos, 0 fallos |
| Portal: TypeScript, lint, formato, build | Correctos |
| Contrato de API administrativa | 65 endpoints coinciden con auth-server |
| npm audit del portal | 0 vulnerabilidades reportadas; no sustituye un análisis completo de dependencias Java |
| Chromium: páginas y flujos del servidor | 7 correctas |
| Chromium: portal + fixture OIDC firmada | 30 correctas; 3 omitidas del perfil de servidor real |
| Chromium: portal + auth-server real con H2 efímera | 11 correctas; 22 omitidas de inyección de la fixture |
| Revisión del parche | git diff --check correcto |


Las pruebas heredadas se contabilizan como ejecuciones, no como requisitos independientes: `OidcComplianceTest` incluye las 30 pruebas de `SecurityFlowTest`. Los skips de Chromium son separación intencionada entre tests de inyección de la fixture y escrituras contra el servidor real; cada grupo se ejecuta en su perfil.

Código de las regresiones: [servidor](../../src/test/java/es/construk/authserver/OidcComplianceTest.java), [portal](../../../portal-admin/e2e/auth.spec.ts), [configuración del portal](../../../portal-admin/src/app/auth/portal-config.spec.ts). [Guía de configuración](../OIDC_CONFIGURATION.md). Evidencia estructurada: [resultados finales](../audit/oidc-final-review-results.json). Los informes y logs completos en `.tmp`/`target` son temporales.
