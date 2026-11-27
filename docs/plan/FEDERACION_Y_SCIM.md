# Diseño: federación de login (P2.9) y aprovisionamiento SCIM (P2.10)

Estado reconciliado el 27-11-2026: P2.9 tiene OIDC, vinculación explícita y opcional por correo verificado, alta por dominio permitido y back-channel logout implementados; falta la prueba con un proveedor real. Contrato vigente en [../FEDERACION.md](../FEDERACION.md). P2.10 (SCIM) sigue siendo diseño pendiente de directorio concreto. Esta página no reabre decisiones firmes de Cons.

## P2.9 Federación de login (Auth Server como RP OIDC)

- **Alcance inicial:** OIDC como proveedor externo. SAML queda fuera por decisión de seguridad de Cons: evitar su superficie y complejidad. Una necesidad futura concreta permitirá reconsiderarlo, previa autorización expresa; no se programa como implementación pendiente ni se activa por la mera petición de un consumidor.
- **Configuración:** un «proveedor de identidad» por entrada (emisor, `client_id`, secreto cifrado como el resto, scopes, `claims` que se aceptan). Se asocia a una o varias aplicaciones; la pantalla de login muestra un botón por proveedor permitido en esa aplicación (reutiliza la marca por aplicación).
- **Flujo:** `authorization_code` + PKCE contra el IdP externo, con `state` y `nonce` ligados a la sesión de login (mismo `PreAuthContext`). Se validan emisor, audiencia, firma (JWKS del IdP, solo RS256/ES256), `nonce` y caducidad.
- **Vinculación de identidades:** vinculación explícita desde una sesión local reciente; opcionalmente `trustedEmail` permite vincular por correo verificado (`email_verified: true` booleano) a una cuenta activa que no sea administradora. Si no existe y su dominio está permitido, puede darse de alta. Este permiso sobre el correo **no** implica confianza en el MFA externo. La guía funcional concreta los controles y restricciones de administración.
- **Alta automática:** desactivada por defecto; si se activa por proveedor, solo con dominios de correo permitidos y rol mínimo.
- **MFA y nivel de garantía:** el MFA del IdP **nunca cuenta**, sin excepción de proveedor «de confianza». `acr`/`amr` externos no sustituyen los factores locales. `trusted_mfa` solo se admite por compatibilidad y se guarda como `false`; el MFA propio se exige según la política efectiva.
- **Logout:** cerrar sesión aquí no cierra la del IdP (se documenta); si el IdP soporta back-channel logout, se acepta con la misma validación estricta que ya usa el BFF.
- **Errores:** respuesta única y sin detalles al usuario (sin enumerar cuentas); detalle en auditoría (`FEDERATED_LOGIN_FAILED`, `IDENTITY_LINKED`, `IDENTITY_UNLINKED`).
- **Pruebas:** un IdP OIDC simulado en el laboratorio de conformidad (ya existe un RP independiente) y, antes de usarlo, un caso real con un proveedor gratuito.

## P2.10 SCIM 2.0 (RFC 7643 / 7644)

- **Recursos:** `Users` y `Groups` (los grupos ya existen con roles heredados, ver `GRUPOS.md`); sin `Bulk` ni `ETag` al principio. Descubrimiento: `ServiceProviderConfig`, `ResourceTypes`, `Schemas`.
- **Autenticación:** token de portador de larga duración emitido por aplicación y con alcance mínimo (solo SCIM de esa aplicación), guardado con hash y rotable; no se reutilizan los tokens de usuario.
- **Aislamiento y propiedad:** un directorio solo ve y modifica los usuarios que él mismo creó o que fueron vinculados a su aplicación (`externalId`). No puede tocar cuentas globales ni administradores.
- **Atributos:** `userName`, `emails`, `active`, `name`; los atributos personalizados de la aplicación se exponen como extensión de esquema. Los atributos que gestiona la persona (foto, preferencias) quedan fuera.
- **Desactivar y borrar:** `active=false` desactiva y revoca sesiones y tokens (barrera de revocación existente); `DELETE` pasa por el borrado RGPD ya implementado (con la retención de auditoría).
- **Conflictos y límites:** `409` por `userName`/correo duplicado, paginación con `count` máximo 100, límite de peticiones por token.
- **Pruebas:** casos de la guía de conformidad del RFC y una prueba de interoperabilidad con un cliente SCIM real antes de publicarlo.

## Dependencias de Cons

1. Elegir proveedor OIDC y entorno para la prueba real P2.9.
2. Identificar directorio y recursos que necesita SCIM (P2.10).

El alcance inicial sin SAML, el rechazo del MFA externo y la vinculación opcional por correo verificado ya están decididos o implementados; no se presentan como preguntas abiertas.
