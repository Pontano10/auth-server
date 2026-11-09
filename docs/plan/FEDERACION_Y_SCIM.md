# Diseño: federación de login (P2.9) y aprovisionamiento SCIM (P2.10)

Estado: P2.9 implementado en su primera parte con los valores propuestos (OIDC, vinculación solo desde una sesión abierta, sin alta automática); guía en [../FEDERACION.md](../FEDERACION.md). P2.10 (SCIM) sigue sin código: se implementa cuando exista un directorio concreto con el que probar.

## P2.9 Federación de login (Auth Server como RP/SP)

- **Alcance inicial:** OIDC como proveedor externo (Google, Microsoft Entra, un IdP de empresa). SAML 2.0 se deja para cuando un cliente lo exija: es mucho más superficie (firmas XML, `RelayState`, metadatos) para un uso menos frecuente.
- **Configuración:** un «proveedor de identidad» por entrada (emisor, `client_id`, secreto cifrado como el resto, scopes, `claims` que se aceptan). Se asocia a una o varias aplicaciones; la pantalla de login muestra un botón por proveedor permitido en esa aplicación (reutiliza la marca por aplicación).
- **Flujo:** `authorization_code` + PKCE contra el IdP externo, con `state` y `nonce` ligados a la sesión de login (mismo `PreAuthContext`). Se validan emisor, audiencia, firma (JWKS del IdP, solo RS256/ES256), `nonce` y caducidad.
- **Vinculación de identidades:** tabla `external_identity(provider, subject, user_id)`. Nunca se vincula por correo sin comprobar que el IdP afirma `email_verified=true` **y** que la persona confirma la vinculación iniciando sesión una vez con su método actual; así un IdP laxo no puede apoderarse de una cuenta existente.
- **Alta automática:** desactivada por defecto; si se activa por proveedor, solo con dominios de correo permitidos y rol mínimo.
- **MFA y nivel de garantía:** el factor del IdP no cuenta como MFA propio salvo que el proveedor se marque «de confianza» (y entonces el `acr`/`amr` que declare se limita a lo que el administrador haya aceptado). Las cuentas con MFA obligatorio lo siguen pasando aquí.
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

## A decidir con Cons

1. ¿Hay un IdP externo concreto que quieras conectar? Propuesta: empezar solo con OIDC y un proveedor; SAML cuando alguien lo pida.
2. ¿La vinculación por correo exige confirmación de la persona? Propuesta: sí, siempre.
3. ¿Hay un directorio (Entra, Google Workspace) que necesite SCIM? Propuesta: esperar a tenerlo; no construir SCIM sin cliente.
