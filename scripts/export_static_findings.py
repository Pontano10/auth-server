#!/usr/bin/env python3
"""Export SpotBugs findings with explicit, conservative triage decisions.

Unknown rule types always remain open. This inventory is not a substitute for
source review or release acceptance.
"""
import argparse
import csv
import xml.etree.ElementTree as ET
from pathlib import Path


TRIAGE = {
    "SPRING_ENDPOINT": (
        "INVENTORY_MARKER", "REVISADO_COMO_INVENTARIO", "Backend",
        "Marca una ruta Spring; por sí sola no demuestra autorización correcta ni una vulnerabilidad. "
        "Relacionar el endpoint con la matriz de autorización antes de release.",
    ),
    "EI_EXPOSE_REP": (
        "ESTADO_MUTABLE", "REVISION_DIFERIDA", "Backend",
        "Puede exponer estado mutable; no se ha demostrado bypass ni fuga. Requiere revisión de código "
        "de getters, DTO y objetos compartidos antes de release.",
    ),
    "EI_EXPOSE_REP2": (
        "ESTADO_MUTABLE", "REVISION_DIFERIDA", "Backend",
        "Puede exponer estado mutable; no se ha demostrado bypass ni fuga. Requiere revisión de código "
        "de getters, DTO y objetos compartidos antes de release.",
    ),
    "IMPROPER_UNICODE": (
        "CANONICALIZACION", "REVISION_DIFERIDA", "Backend/IAM",
        "Revisar normalización y comparaciones en el contexto del protocolo/identificador afectado. "
        "No aplicar normalización genérica a issuer, URI, redirect URI ni parámetros OAuth.",
    ),
    "THROWS_METHOD_THROWS_RUNTIMEEXCEPTION": (
        "CALIDAD_API", "REVISION_DIFERIDA", "Backend",
        "Declaración amplia de RuntimeException; es calidad de API y manejo de errores, no una "
        "vulnerabilidad por sí sola. La revisión de código queda aplazada.",
    ),
    "THROWS_METHOD_THROWS_CLAUSE_BASIC_EXCEPTION": (
        "CALIDAD_API", "REVISION_DIFERIDA", "Backend",
        "Declaración amplia de excepción; revisar en la revisión de código y mantener errores externos "
        "genéricos. El aviso aislado no demuestra exposición ni bypass.",
    ),
    "SERVLET_PARAMETER": (
        "ENTRADA_HTTP", "REVISION_DIFERIDA", "Backend",
        "El parámetro HTTP es entrada no confiable por definición. La decisión depende de validación "
        "y uso en este sink; revisar con la matriz de endpoints antes de release.",
    ),
    "SERVLET_HEADER": (
        "ENTRADA_HTTP", "REVISION_DIFERIDA", "Backend",
        "La cabecera HTTP es entrada no confiable por definición. Revisar validación y sink concreto; "
        "el aviso no prueba por sí solo una inyección.",
    ),
    "SERVLET_QUERY_STRING": (
        "ENTRADA_HTTP", "REVISION_DIFERIDA", "Backend",
        "La query string es entrada no confiable. Se han comprobado límites en flujos de retorno y "
        "proxy; falta revisar cada ubicación en la revisión de código.",
    ),
    "SERVLET_CONTENT_TYPE": (
        "ENTRADA_HTTP", "REVISION_DIFERIDA", "Backend",
        "Content-Type procede de la petición. Revisar parser, allowlist y respuesta del filtro; el "
        "marcador no prueba por sí mismo una inyección.",
    ),
    "SERVLET_HEADER_USER_AGENT": (
        "ENTRADA_HTTP", "REVISION_DIFERIDA", "Backend",
        "User-Agent es una cabecera controlada por el cliente. Revisar que solo se use para telemetría "
        "y no para autorización.",
    ),
    "CRLF_INJECTION_LOGS": (
        "REGISTRO", "REVISION_DIFERIDA", "Backend",
        "Se eliminaron mensajes de excepción remotos en los logs BFF y del recurso estático. Los usos "
        "restantes deben confirmarse como metadatos internos/valores tipados; revisar en el retest.",
    ),
    "REDOS": (
        "REGEX", "REVISADO_CON_LIMITES", "Backend",
        "Las entradas asociadas tienen límites de longitud documentados (rutas/returnTo 512, query 2048, "
        "scopes 512); no se observó entrada ilimitada para el patrón señalado.",
    ),
    "UNVALIDATED_REDIRECT": (
        "REDIRECCION", "REVISADO_CON_CONTROLES", "Backend",
        "El destino procede de una petición de autorización validada/registrada o de returnTo limitado "
        "al portal. Verificar esos controles al modificar el flujo.",
    ),
    "COOKIE_USAGE": (
        "COOKIE_BFF", "REVISADO_CON_CONTROLES", "Backend",
        "Las cookies BFF usan prefijo __Host-, Secure, HttpOnly, Path=/ y SameSite; contienen el "
        "identificador de sesión, no tokens OAuth.",
    ),
    "SQL_INJECTION_SPRING_JDBC": (
        "SQL", "REVISADO_CON_PARAMETROS", "Backend",
        "Las consultas de retención usan SQL constante y valores bind de JdbcTemplate; no interpolan "
        "identificadores ni fragmentos aportados por el usuario.",
    ),
    "UNSAFE_HASH_EQUALS": (
        "COMPARACION", "FALSO_POSITIVO_DOCUMENTADO", "Backend",
        "El aviso cae en el switch de nombres públicos de algoritmo (RS/ES); no compara digests "
        "secretos. Las comparaciones de tokens/digests usan MessageDigest.isEqual.",
    ),
    "HRS_REQUEST_PARAMETER_TO_HTTP_HEADER": (
        "CABECERA_RESPUESTA", "REVISADO_CON_ALLOWLIST", "Backend",
        "El identificador reflejado en la respuesta acepta solo [A-Za-z0-9._-]{8,64}; los demás valores "
        "se sustituyen por UUID.",
    ),
    "UWF_FIELD_NOT_INITIALIZED_IN_CONSTRUCTOR": (
        "CONFIGURACION_BFF", "REVISADO_CON_VALIDACION", "Backend",
        "Spring enlaza estas propiedades al inicio; SecurityConfig valida la configuración cuando el "
        "BFF está habilitado y rechaza issuer/origin incompletos. Mantener pruebas de propiedades.",
    ),
    "REC_CATCH_EXCEPTION": (
        "MANEJO_ERRORES", "REVISION_DIFERIDA", "Backend",
        "El límite de generación de claves convierte errores criptográficos en respuesta genérica 500. "
        "Revisar la amplitud del catch en la revisión de código.",
    ),
    "EQ_DOESNT_OVERRIDE_EQUALS": (
        "CALIDAD_OBJETOS", "REVISION_DIFERIDA", "Backend",
        "Posible inconsistencia de igualdad de SecurityUser; no se ha demostrado impacto de autorización. "
        "Revisar usos en colecciones en la revisión de código.",
    ),
    "SE_NO_SERIALVERSIONID": (
        "CALIDAD_SERIALIZACION", "SIN_IMPACTO_SEGURIDAD_IDENTIFICADO", "Backend",
        "Aviso de compatibilidad de serialización; no se identificó frontera de deserialización insegura "
        "asociada a estas clases.",
    ),
    "PZLA_PREFER_ZERO_LENGTH_ARRAYS": (
        "CALIDAD_CODIGO", "SIN_IMPACTO_SEGURIDAD_IDENTIFICADO", "Backend",
        "Preferencia de estilo/performance para arrays vacíos; sin impacto de seguridad identificado.",
    ),
    "CT_CONSTRUCTOR_THROW": (
        "CALIDAD_CODIGO", "SIN_IMPACTO_SEGURIDAD_IDENTIFICADO", "Backend",
        "Constructor que falla al validar su inicialización; no se identificó un bypass o exposición.",
    ),
    "RCN_REDUNDANT_NULLCHECK_OF_NONNULL_VALUE": (
        "CALIDAD_CODIGO", "SIN_IMPACTO_SEGURIDAD_IDENTIFICADO", "Backend",
        "Comprobación null redundante según análisis estático; sin impacto de seguridad identificado.",
    ),
    "SS_SHOULD_BE_STATIC": (
        "CALIDAD_CODIGO", "SIN_IMPACTO_SEGURIDAD_IDENTIFICADO", "Backend",
        "Campo que podría ser estático; observación de calidad sin impacto de seguridad identificado.",
    ),
    "BX_UNBOXING_IMMEDIATELY_REBOXED": (
        "CALIDAD_CODIGO", "SIN_IMPACTO_SEGURIDAD_IDENTIFICADO", "Backend",
        "Conversión boxing/unboxing redundante; observación de calidad/performance.",
    ),
    "RV_RETURN_VALUE_IGNORED_NO_SIDE_EFFECT": (
        "CALIDAD_CODIGO", "REVISION_DIFERIDA", "Backend",
        "Se ignora un valor de retorno que SpotBugs considera sin efecto; revisar el contrato del método "
        "en el contexto de la revisión de código.",
    ),
}

def immutable_record_findings(
    class_name: str, components: tuple[str, ...], test_name: str = "RecordCopiesTest"
):
    """Triage only collection accessors covered by defensive-copy regression tests."""
    rationale = (
        "El constructor compacto conserva una copia no modificable de la colección y admite null "
        f"cuando el contrato lo permite. {test_name} comprueba aislamiento frente a cambios del "
        "origen y rechazo de mutaciones desde el accessor generado."
    )
    return {
        (finding_type, class_name, component): (
            "COPIA_INMUTABLE_VERIFICADA",
            "REVISADO_CON_INMUTABILIDAD",
            "Backend/DTO",
            rationale,
        )
        for finding_type in ("EI_EXPOSE_REP", "EI_EXPOSE_REP2")
        for component in components
    }


TRIAGE_BY_CALLED_METHOD = {
    ("RV_RETURN_VALUE_IGNORED_NO_SIDE_EFFECT",
     "es.construk.authserver.controller.PasskeyLoginController", "verify",
     "jakarta.servlet.http.HttpServletRequest", "changeSessionId", "()Ljava/lang/String;"): (
        "ROTACION_SESION_VERIFICADA", "REVISADO_CON_CONTROLES", "Backend/IAM",
        "changeSessionId rota el identificador de la sesión existente; su retorno es el nuevo ID y "
        "no hace falta para continuar. PasskeyFlowTest verifica la rotación y la continuación del "
        "flujo sin contraseña. El aviso está limitado a esta llamada y no a otros retornos ignorados.",
    ),
}

COLLABORATOR_RATIONALE = (
    "Constructor de un bean singleton de Spring: el campo es un colaborador inyectado por el "
    "contenedor ({detail}), no un valor mutable del llamante. Revisión de código: ningún código de "
    "producción modifica esa configuración fuera del enlace inicial de Spring y la clase no "
    "devuelve el campo mediante accessors. Una copia defensiva no es posible ni útil."
)


def collaborator_findings(class_name: str, detail: str):
    """Triage EI_EXPOSE_REP2 on a Spring constructor that only stores injected collaborators."""
    return {
        ("EI_EXPOSE_REP2", class_name, "<init>"): (
            "COLABORADOR_INYECTADO",
            "REVISADO_CON_CONTROLES",
            "Backend",
            COLLABORATOR_RATIONALE.format(detail=detail),
        )
    }


TRIAGE_BY_FINDING = {
    ('CRLF_INJECTION_LOGS', 'es.construk.authserver.config.PortalAdminStaticConfig$1', 'getResource'): ('REGISTRO_SIN_ENTRADA_EXTERNA', 'REVISADO_CON_CONTROLES', 'Backend', 'El mensaje registra solo el nombre simple de la clase de la excepción y una constante; no incluye la ruta pedida ni el mensaje de la excepción, así que ninguna entrada del cliente llega al log.'),
    ('CRLF_INJECTION_LOGS', 'es.construk.authserver.service.AdminEndpointPolicyAudit', 'auditAdminEndpoints'): ('REGISTRO_SIN_ENTRADA_EXTERNA', 'REVISADO_CON_CONTROLES', 'Backend', 'Las líneas registradas se construyen con el nombre del método y el patrón de ruta de los mapeos de Spring (código desplegado, no entrada HTTP) al arrancar. No hay datos del cliente.'),
    ('CRLF_INJECTION_LOGS', 'es.construk.authserver.service.OutboxDispatcher', 'dispatch'): ('REGISTRO_SIN_ENTRADA_EXTERNA', 'REVISADO_CON_CONTROLES', 'Backend', 'Se registran el id del evento (generado por el servidor), el tipo (constante interna) y el nombre de la clase de la excepción; el mensaje de la excepción se omite a propósito porque puede contener datos del destinatario.'),
    ('CRLF_INJECTION_LOGS', 'es.construk.authserver.service.OutboxStore', 'finish'): ('REGISTRO_SIN_ENTRADA_EXTERNA', 'REVISADO_CON_CONTROLES', 'Backend', 'Se registran id del evento, tipo y código de resultado, todos valores internos del servidor (identificador generado, constante y código fijo); ninguno procede de una petición.'),
    ('XSS_SERVLET', 'es.construk.authserver.web.AuthorizationSessionLockFilter', 'unavailable'): ('CONSTANTE_EN_RESPUESTA_JSON', 'REVISADO_CON_CONTROLES', 'Backend', 'unavailable solo se invoca con dos literales fijos («OP session is busy» y «OP session coordination is unavailable»), sin entrada del cliente ni caracteres que escapar en JSON. La respuesta es application/json con Cache-Control no-store.'),
    ('SERVLET_CONTENT_TYPE', 'es.construk.authserver.web.BasicApiRequestFilter', 'doFilterInternal'): ('VALIDACION_ESTRICTA', 'REVISADO_CON_CONTROLES', 'Backend', 'La cabecera Content-Type se usa solo para comparar con application/json mediante MediaType.parseMediaType; una cabecera ausente o mal formada devuelve 415 y nunca se refleja en la respuesta. AuthenticationFiltersTest cubre los casos nulo, text/plain y mal formado.'),
    ('SERVLET_HEADER_USER_AGENT', 'es.construk.authserver.web.AuthHandlers', 'ua'): ('ENTRADA_ACOTADA', 'REVISADO_CON_CONTROLES', 'Backend', 'El User-Agent se usa para etiquetar el navegador (BrowserLabel devuelve valores de un conjunto cerrado de constantes), para calcular un hash y para guardarlo recortado a 256 caracteres (AuthLoginEventService.clip); el correo lo escapa con HtmlUtils y lo limita a 120. El tamaño de cabecera está limitado a 16 KB.'),
    ('RV_RETURN_VALUE_IGNORED_NO_SIDE_EFFECT', 'es.construk.authserver.controller.AuthController', 'authorize'): ('COMPROBACION_DE_SESION_VALIDA', 'REVISADO_CON_CONTROLES', 'Backend', 'getCreationTime se llama solo para que lance IllegalStateException si la HttpSession fue invalidada; el valor es irrelevante y la excepción se traduce a login_required. Es una comprobación de vigencia intencionada.'),
    ('RV_RETURN_VALUE_IGNORED_NO_SIDE_EFFECT', 'es.construk.authserver.controller.LogoutController', 'logout'): ('COMPROBACION_DE_SESION_VALIDA', 'REVISADO_CON_CONTROLES', 'Backend', 'getCreationTime se llama solo para detectar una sesión ya invalidada (IllegalStateException marca valid=false); el valor devuelto no se necesita.'),
    ('RV_RETURN_VALUE_IGNORED_NO_SIDE_EFFECT', 'es.construk.authserver.controller.PasskeyController', 'withBrowser'): ('COMPROBACION_DE_SESION_VALIDA', 'REVISADO_CON_CONTROLES', 'Backend', 'getCreationTime se llama solo para que una sesión invalidada lance IllegalStateException, que se traduce a denegación; el valor no se usa.'),
    ('REC_CATCH_EXCEPTION', 'es.construk.authserver.service.AdminKeyService', 'generatePair'): ('EXCEPCION_TRADUCIDA', 'REVISADO_CON_CONTROLES', 'Backend', 'Los generadores de claves JCA declaran varias excepciones comprobadas; el catch las convierte en un 500 genérico («No se pudo generar la clave») conservando la causa solo en el servidor. No se oculta ninguna RuntimeException de lógica propia ni se acepta una clave fallida.'),
    ('REC_CATCH_EXCEPTION', 'es.construk.authserver.service.ClientAuthenticationService', 'verifyAssertion'): ('FALLO_CERRADO', 'REVISADO_CON_CONTROLES', 'Backend/IAM', 'Cualquier excepción durante la verificación de la firma de la aserción termina en invalid_client (fallo cerrado), y OAuthClientAuthException se relanza intacta para conservar su código. No hay ruta que acepte al cliente tras un error.'),
    ("EI_EXPOSE_REP2", "es.construk.authserver.web.FlowSession", "<init>"): (
        "ENVOLTORIO_DE_SESION",
        "REVISADO_CON_CONTROLES",
        "Backend",
        "FlowSession es un envoltorio por petición que delega en la HttpSession real y antepone un "
        "prefijo de transacción a los atributos; conservar la referencia es su función y "
        "FlowSession.lock devuelve la sesión real para compartir el mismo cerrojo.",
    ),
    ("USO_UNSAFE_ACCESSIBLE_OBJECT_SYNCHRONIZATION", "es.construk.authserver.web.PreAuthContext", "persist"): (
        "CERROJO_DE_SESION_DELIBERADO",
        "REVISADO_CON_CONTROLES",
        "Backend/IAM",
        "Se sincroniza sobre la HttpSession a propósito: es el cerrojo compartido por todos los "
        "controladores del flujo (FlowSession.lock desenvuelve el envoltorio para usar siempre el "
        "mismo objeto) y no es un objeto accesible por código no confiable. persist ignora la "
        "invalidación concurrente por logout. La exclusión entre nodos del clúster no depende de "
        "este monitor.",
    ),
    ("EQ_DOESNT_OVERRIDE_EQUALS", "es.construk.authserver.config.SecurityUser", ""): (
        "IGUALDAD_POR_USERNAME",
        "REVISADO_CON_CONTROLES",
        "Backend/IAM",
        "SecurityUser hereda de org.springframework.security.core.userdetails.User una igualdad "
        "por username; la columna username de la entidad User es única, de modo que userId, "
        "passwordChangedAt y securityEpoch no pueden diferir para un mismo username en un instante. "
        "No se usa como clave de autorización.",
    ),
    **collaborator_findings("es.construk.authserver.bff.BffApiProxyController", "propiedades del BFF y almacén de sesiones"),
    **collaborator_findings("es.construk.authserver.bff.BffLoginController", "propiedades del BFF y almacén de sesiones"),
    **collaborator_findings("es.construk.authserver.bff.BffLogoutController", "propiedades del BFF y almacén de sesiones"),
    **collaborator_findings("es.construk.authserver.bff.BffSessionController", "propiedades del BFF y almacén de sesiones"),
    **collaborator_findings("es.construk.authserver.bff.JdbcBffLoginTransactions", "JdbcTemplate"),
    **collaborator_findings("es.construk.authserver.bff.JdbcBffSessionStore", "JdbcTemplate"),
    **collaborator_findings("es.construk.authserver.config.SecurityConfig", "OidcProperties"),
    **collaborator_findings("es.construk.authserver.controller.AuthController", "servicio de passkeys y servicio PAR"),
    **collaborator_findings("es.construk.authserver.security.EncryptedJsonCodec", "ObjectMapper"),
    **collaborator_findings("es.construk.authserver.service.AuthLoginEventService", "repositorios de eventos y servicio de correo"),
    **collaborator_findings("es.construk.authserver.service.DiscoveryService", "OidcProperties y PushedAuthorizationProperties"),
    **collaborator_findings("es.construk.authserver.service.SectorIdentifierDocumentFetcher", "ObjectMapper"),
    **collaborator_findings("es.construk.authserver.service.mail.IdentityMailService", "outbox, ObjectMapper y PasswordRecoveryProperties"),
    **collaborator_findings("es.construk.authserver.web.AuthenticationRateLimitFilter", "OidcProperties"),
    **collaborator_findings("es.construk.authserver.web.JdbcAuthorizationSessionLockManager", "DataSource"),
    **collaborator_findings("es.construk.authserver.web.JdbcRateLimitStore", "JdbcTemplate"),
    (
        "WEAK_MESSAGE_DIGEST_SHA1",
        "es.construk.authserver.security.BreachedPasswordChecker",
        "sha1",
    ): (
        "HIBP_PROTOCOL_SHA1",
        "REVISADO_CON_CONTROLES",
        "Backend/IAM",
        "SHA-1 se usa solo para consultar Pwned Passwords: el contrato de HIBP Range API requiere "
        "ese hash y solo recibe sus primeros cinco caracteres. "
        "BreachedPasswordCheckerTest.httpRangeRequestSendsOnlyTheFiveCharacterHashPrefixAndEnablesPadding "
        "verifica la ruta HTTP y Add-Padding; SHA-1 no se usa para almacenar credenciales ni para "
        "autenticar o firmar tokens. Referencia: https://haveibeenpwned.com/API/v3.",
    ),
    (
        "EI_EXPOSE_REP",
        "es.construk.authserver.bff.BffHttp$Response",
        "headers",
    ): (
        "COPIA_INMUTABLE_VERIFICADA",
        "REVISADO_CON_INMUTABILIDAD",
        "Backend/BFF",
        "El constructor copia el mapa con Collectors.toUnmodifiableMap y sus valores con "
        "List.copyOf. BffHttpTest verifica que mutar mapa/listas de origen no afecta al resultado "
        "y que el accessor no permite mutaciones. SpotBugs marca el accessor generado del record.",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.config.ConfigDocument", ("apps",)
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.config.ConfigDocument$AppConfig",
        ("roles", "audiences", "clients"),
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.config.ConfigDocument$AudienceConfig", ("endpoints",)
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.config.ConfigDocument$EndpointConfig", ("roles",)
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.config.ConfigDocument$ClientConfig",
        (
            "redirectUris",
            "postLogoutRedirectUris",
            "scopes",
            "grantTypes",
            "allowedClaims",
            "audiences",
        ),
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.request.ClientCreateRequest",
        ("redirectUris", "postLogoutRedirectUris", "scopes", "grantTypes", "allowedClaims"),
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.request.ClientUpdateRequest",
        ("redirectUris", "postLogoutRedirectUris", "scopes", "grantTypes", "allowedClaims"),
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.ClientResponse",
        ("redirectUris", "postLogoutRedirectUris", "scopes", "grantTypes", "allowedClaims"),
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.internal.TokenIntrospectionResult",
        ("claims", "scopesList", "authorities"),
        "TokenIntrospectionResultTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.util.OidcClaimsRequest$Request",
        (
            "idToken",
            "userInfo",
            "essentialIdToken",
            "essentialUserInfo",
            "idTokenQualifiers",
            "userInfoQualifiers",
        ),
        "OidcClaimsRequestTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.AdminUserDetailsResponse",
        ("rolesByApp", "appStates"),
        "AdminUserDetailsResponseTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.AppRolesResponse",
        ("roles",),
        "AdminUserDetailsResponseTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.SessionSecurityResponse",
        ("improvements", "warnings"),
        "SessionSecurityResponseTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.AdminMeResponse",
        ("authorities",),
        "AdminResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.ConsentResponse",
        ("scopes",),
        "AdminResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.CoordinateCardGenerateResponse",
        ("cells",),
        "AdminResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.EndpointPolicyResponse",
        ("roles",),
        "AdminResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.PagedResponse",
        ("items",),
        "AdminResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.ProvisionUserDetailsResponse",
        ("roles",),
        "AdminResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.ProvisionUserResponse",
        ("roles",),
        "AdminResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.ProvisionUserSummaryResponse",
        ("roles",),
        "AdminResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.SecurityRuleDto",
        ("authorities",),
        "AdminResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.SessionResponse",
        ("scopes",),
        "AdminResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.response.UserSummaryResponse",
        ("roles",),
        "AdminResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.service.PersonalDataService$Photo",
        ("data",),
        "PersonalDataPhotoTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.service.SecurityInsightsService$Locks",
        ("blockedUsers", "appLocks"),
        "SecurityInsightsResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.service.SecurityInsightsService$FailedAttempts",
        ("byReason", "items"),
        "SecurityInsightsResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.service.SecurityInsightsService$LogoutDeliveries",
        ("items",),
        "SecurityInsightsResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.service.ActivityInsightsService$Activity",
        ("series", "attention"),
        "ActivityInsightsResponseCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.request.AppAdminUsersUpdateRequest",
        ("userIds",),
        "AdminRequestCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.request.ClientAudiencesUpdateRequest",
        ("audienceIds",),
        "AdminRequestCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.request.EndpointPolicyRolesRequest",
        ("roles",),
        "AdminRequestCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.request.ProvisionUserRequest",
        ("roles",),
        "AdminRequestCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.request.UserRolesUpdateRequest",
        ("roles",),
        "AdminRequestCollectionsTest",
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.config.ConfigImportRequest", ("secretos",)
    ),
    **immutable_record_findings(
        "es.construk.authserver.data.config.ConfigImportResult", ("acciones",)
    ),
}


TRIAGE_BY_CLASS = {
    ('IMPROPER_UNICODE', 'es.construk.authserver.bff.BffApiProxyController'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. Los nombres de cabecera HTTP no distinguen mayúsculas y solo se comparan con la lista blanca FORWARDED_HEADERS.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.bff.BffOidcClient'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. token_type «bearer» no distingue mayúsculas (RFC 6750); cualquier otro valor se rechaza.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.security.BreachedPasswordChecker'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. El modo de configuración se compara con la constante «hibp»; cualquier otro valor (incluido el valor por defecto «off») deja la comprobación desactivada, que es la semántica documentada de IDENTITY_PASSWORD_BREACH_CHECK.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.AdminAttributeService'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. El valor booleano de un atributo se pasa a minúsculas con Locale.ROOT y solo se acepta «true» o «false»; se guarda la forma canónica.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.AdminEndpointPolicyAudit'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. El método HTTP del mapeo de Spring se compara con el de la política al auditar al arrancar; no interviene entrada externa.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.AuthorizationService'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. validateGrant compara el grant que pide el código del servidor (constante enrutada con grant_type exacto en el controlador) con los tipos registrados del cliente.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.BackchannelHttpClient$1'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. Fija la resolución DNS al destino ya validado: el host solicitado debe coincidir (sin distinguir mayúsculas, como los nombres DNS) con el host del destino; si no, UnknownHostException. Un host no ASCII no coincide y falla cerrado.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.ClientAuthenticationService'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. El encabezado typ del JWT de autenticación solo se acepta si es JWT o client-authentication+jwt; cualquier otro falla con invalid_client.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.ConfigTransferService'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. El formato de token (jwt/opaque) del documento de configuración se compara con el actual; es un valor enumerado.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.EmailIdentityService'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. El método MFA es un valor enumerado interno (EMAIL_CODE), no un identificador introducido por el usuario.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.FactorRecoveryService'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. El método MFA es un valor enumerado interno (EMAIL_CODE), no un identificador introducido por el usuario.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.InvitationService'): ("NORMALIZACION_DE_CORREO", "REVISADO_CON_CONTROLES", "Backend/IAM", 'La dirección se recorta y se pasa a minúsculas con Locale.ROOT, se limita a 254 caracteres y se valida con IdentityMailService.mailbox antes de crear la invitación; no se aplica normalización Unicode que pudiera unir identidades distintas.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.JwtService'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. Los nombres de algoritmo JWS (RS256…ES512) y el typ JWT son constantes ASCII; un algoritmo no soportado no firma ni verifica nada.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.MfaPolicyService'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. El método MFA se convierte con toUpperCase(Locale.ROOT) a un valor del enumerado MfaMethod; un valor desconocido produce NotImplementedException (fallo cerrado).'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.SectorIdentifierDocumentFetcher'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. El esquema https y el Content-Type application/json se comparan sin distinguir mayúsculas según sus RFC; el resto se rechaza.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.SectorIdentifierDocumentFetcher$2'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. Fija la resolución DNS al destino validado; si el host solicitado no coincide, UnknownHostException. Un host no ASCII no coincide y falla cerrado.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.SectorIdentifierPolicy'): ("CANONICALIZACION_DE_HOST", "REVISADO_CON_CONTROLES", "Backend/IAM", 'El host se canonicaliza con IDN.toASCII(USE_STD3_ASCII_RULES) y minúsculas Locale.ROOT antes de compararlo con la política; el esquema debe ser https.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.service.TokenIntrospectionService'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. client_credentials se compara con los tipos de concesión registrados; es una constante del protocolo.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.util.OAuthClientIdMetadataUrls'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. El esquema de una URL de metadatos de cliente solo se acepta si es https.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.util.OAuthUris'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. Esquema y localhost se comparan en minúsculas con Locale.ROOT para decidir si un redirect de bucle local es admisible; los redirect_uri se comparan por igualdad exacta con los registrados.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.util.StringUtils'): ("USO_NO_DE_SEGURIDAD", "REVISADO_CON_CONTROLES", "Backend/IAM", 'normalizeForSearch (NFD sin diacríticos) solo sirve para buscar texto en la administración; no se usa para identificadores, credenciales, URIs ni autorización.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.web.AuthenticationRateLimitFilter'): ("CLAVE_ACOTADA_Y_HASHEADA", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Esquema y usuario se pasan a minúsculas con Locale.ROOT para construir claves del limitador (que se acotan y se hashean); así variantes de mayúsculas comparten cubo, lo que es más estricto, no menos.'),
    ('IMPROPER_UNICODE', 'es.construk.authserver.web.LoginLockCheckFilter'): ("COMPARACION_ASCII", "REVISADO_CON_CONTROLES", "Backend/IAM", 'Comparación de un token de protocolo ASCII con una constante mediante equalsIgnoreCase/toLowerCase(Locale.ROOT) (sin dependencia de la configuración regional); no se normaliza Unicode ni se usa como identificador de seguridad. El método HTTP POST se compara sin distinguir mayúsculas; no interviene entrada de usuario.'),
    ('THROWS_METHOD_THROWS_CLAUSE_BASIC_EXCEPTION', 'es.construk.authserver.config.SecurityConfig'): ("API_DE_FRAMEWORK", "REVISADO_CON_CONTROLES", "Backend", 'Los métodos @Bean que construyen SecurityFilterChain declaran throws Exception porque HttpSecurity.build() y su configuración lo exigen; un fallo impide arrancar la aplicación (fallo cerrado). No es una vulnerabilidad.'),
    ('THROWS_METHOD_THROWS_CLAUSE_BASIC_EXCEPTION', 'es.construk.authserver.util.PemUtils'): ("FALLO_CERRADO", "REVISADO_CON_CONTROLES", "Backend", 'Las lecturas de claves PEM propagan excepciones de JCA/IO; los llamantes (JwtService.jwsSigner e IdTokenSigningAlgorithms) las convierten en IllegalStateException o en «clave no utilizable», así que una clave inválida nunca firma ni se publica.'),
    ('SERVLET_HEADER', 'es.construk.authserver.bff.BffApiProxyController'): ("CABECERAS_EN_LISTA_BLANCA", "REVISADO_CON_VALIDACION", "Backend", 'Solo se reenvían las cabeceras de la lista FORWARDED_HEADERS, con un máximo de 256 caracteres y sin caracteres de control; el destino es fijo y la autorización la pone el BFF con el token de la sesión, no el cliente.'),
    ('SERVLET_QUERY_STRING', 'es.construk.authserver.bff.BffApiProxyController'): ("VALIDACION_ESTRICTA", "REVISADO_CON_VALIDACION", "Backend", 'La ruta debe cumplir una expresión regular, medir como máximo 512 caracteres y no contener segmentos «.» ni «..»; la query debe cumplir una expresión regular y tener escapes % bien formados (BffApiProxyTest cubre escapes mal formados). Se rechaza con 400 antes de llamar al servidor.'),
    ('SERVLET_HEADER', 'es.construk.authserver.bff.BffCsrf'): ("COMPARACION_ESTRICTA", "REVISADO_CON_VALIDACION", "Backend", 'Origin se compara con equals contra el origen configurado, Sec-Fetch-Site solo con la constante same-origin y X-CSRF-Token con MessageDigest.isEqual (tiempo constante). Ningún valor se refleja ni se registra.'),
    ('SERVLET_HEADER', 'es.construk.authserver.controller.AuthController'): ("HASH_O_RECORTE", "REVISADO_CON_VALIDACION", "Backend", 'X-Device-Id y X-IMEI solo se almacenan como hash (AuthLoginEventService.hash) y X-App-Version se recorta a 64 caracteres antes de guardarse mediante parámetros de consulta nativa enlazados; no se interpretan ni se reflejan.'),
    ('SERVLET_PARAMETER', 'es.construk.authserver.controller.AuthController'): ("PARAMETROS_VALIDADOS", "REVISADO_CON_VALIDACION", "Backend", 'Los parámetros OAuth se leen con OAuthParameters.single/ResourceIndicators.singleRaw, que rechazan valores repetidos o ambiguos; OAuthParameterFilter ya rechaza duplicados en /token, /introspect, /revoke y /logout. Los valores solo se comparan o se pasan a servicios que los validan (cliente, redirect registrado, PKCE) y nunca se reflejan sin validar. transaction_id debe ser un UUID (PreAuthContext.get) y coincidir con la petición original.'),
    ('SERVLET_QUERY_STRING', 'es.construk.authserver.controller.InvitationController'): ("QUERY_RECHAZADA", "REVISADO_CON_VALIDACION", "Backend", 'La presencia de query string en un POST de credenciales se rechaza sin procesar nada, para que no viajen secretos en la URL.'),
    ('SERVLET_QUERY_STRING', 'es.construk.authserver.controller.MfaController'): ("QUERY_RECHAZADA", "REVISADO_CON_VALIDACION", "Backend", 'La presencia de query string en la comprobación de código de recuperación se trata como error, para que no viajen secretos en la URL; el valor nunca se usa.'),
    ('SERVLET_PARAMETER', 'es.construk.authserver.controller.PasskeyController'): ("PARAMETROS_VALIDADOS", "REVISADO_CON_VALIDACION", "Backend", 'Solo se comprueba la presencia de transaction_id; la validación (UUID, sesión y flujo) la hace PreAuthContext.authenticated.'),
    ('SERVLET_QUERY_STRING', 'es.construk.authserver.controller.PasswordRecoveryController'): ("QUERY_RECHAZADA", "REVISADO_CON_VALIDACION", "Backend", 'La presencia de query string en las peticiones de recuperación se rechaza para que no viajen datos sensibles en la URL; el nombre de usuario tiene un máximo de 255 caracteres.'),
    ('SERVLET_HEADER', 'es.construk.authserver.service.PushedAuthorizationRequestService'): ("PARAMETROS_VALIDADOS", "REVISADO_CON_VALIDACION", "Backend", 'La cabecera Authorization solo se pasa a la autenticación del cliente (ClientAuthenticationService), que la valida y falla cerrado.'),
    ('SERVLET_PARAMETER', 'es.construk.authserver.service.PushedAuthorizationRequestService'): ("PARAMETROS_VALIDADOS", "REVISADO_CON_VALIDACION", "Backend", 'El tamaño del cuerpo se limita antes de leer (getMaxRequestBytes y encodedSize), se rechaza query string, request_uri y valores ambiguos, y el cliente se autentica antes de almacenar el payload.'),
    ('SERVLET_QUERY_STRING', 'es.construk.authserver.service.PushedAuthorizationRequestService'): ("QUERY_RECHAZADA", "REVISADO_CON_VALIDACION", "Backend", 'PAR rechaza cualquier query string con invalid_request; solo se acepta el cuerpo de formulario.'),
    ('SERVLET_PARAMETER', 'es.construk.authserver.web.AuthHandlers'): ("NORMALIZACION_COMO_SPRING", "REVISADO_CON_VALIDACION", "Backend", 'username replica el recorte (trim) que hace el filtro de formulario de Spring para que el bloqueo y el rate limit usen la misma clave; el valor se valida (longitud máxima 255) en LoginLockCheckFilter.'),
    ('SERVLET_HEADER', 'es.construk.authserver.web.AuthenticationRateLimitFilter'): ("CLAVE_ACOTADA_Y_HASHEADA", "REVISADO_CON_VALIDACION", "Backend", 'Origin solo cuenta si es un origen absoluto de la lista permitida (sin usuario, query, fragmento ni ruta, máximo 512) y Authorization se limita a 1024 caracteres; todas las claves de límite pasan por hasher.rateLimitKey, así que no hay claves arbitrarias en el almacén.'),
    ('SERVLET_PARAMETER', 'es.construk.authserver.web.AuthenticationRateLimitFilter'): ("CLAVE_ACOTADA_Y_HASHEADA", "REVISADO_CON_VALIDACION", "Backend", 'client_id solo genera una clave si mide como máximo 100 caracteres y la clave se hashea con hasher.rateLimitKey antes de llegar al almacén.'),
    ('SERVLET_PARAMETER', 'es.construk.authserver.web.AuthorizationErrors'): ("PARAMETROS_VALIDADOS", "REVISADO_CON_VALIDACION", "Backend", 'response_mode solo acepta un valor vacío o query, y la redirección de error solo ocurre tras authorizationService.validateRedirect con el redirect_uri registrado; el resto responde JSON sin reflejar la entrada.'),
    ('SERVLET_HEADER', 'es.construk.authserver.web.BasicApiRequestFilter'): ("COMPARACION_ESTRICTA", "REVISADO_CON_VALIDACION", "Backend", 'Sec-Fetch-Site solo se compara con la constante cross-site para rechazar con 403; el valor no se usa de otro modo.'),
    ('SERVLET_PARAMETER', 'es.construk.authserver.web.LoginLockCheckFilter'): ("PARAMETROS_VALIDADOS", "REVISADO_CON_VALIDACION", "Backend", 'Se exige exactamente un username de como máximo 255 caracteres y un password; cualquier otro caso responde con el fallo genérico «session» sin diferenciar el motivo.'),
    ('SERVLET_PARAMETER', 'es.construk.authserver.web.OAuthParameterFilter'): ("PARAMETROS_VALIDADOS", "REVISADO_CON_VALIDACION", "Backend", 'El filtro rechaza con 400 cualquier parámetro repetido en los endpoints OAuth y entrega a los demás filtros copias de los arrays (PR #143); su función es justamente reducir la ambigüedad de la entrada.'),
    ('SERVLET_PARAMETER', 'es.construk.authserver.web.PreAuthContext'): ("PARAMETROS_VALIDADOS", "REVISADO_CON_VALIDACION", "Backend", 'transaction_id debe aparecer una sola vez y cumplir la expresión regular de UUID antes de buscarse en las transacciones de la sesión; cualquier otro valor devuelve null.'),
    ('SERVLET_HEADER', 'es.construk.authserver.web.RequestCorrelationFilter'): ("VALIDACION_ESTRICTA", "REVISADO_CON_VALIDACION", "Backend", 'El X-Request-Id entrante solo se acepta si cumple [A-Za-z0-9._-]{8,64}; en otro caso se genera un UUID, por lo que no puede inyectar saltos de línea en logs ni cabeceras.'),
}


# P1.5, revisión del 30-11-2026 sobre el inventario regenerado (DA-43).
REQUEST_DTO_RATIONALE = (
    "Record de entrada o de respuesta que vive dentro de una sola petición: la colección la crea "
    "Jackson al leer el cuerpo o el servicio al preparar la respuesta, no se guarda en campos, "
    "cachés ni estáticos (revisado: ninguna de estas clases tiene caché ni estado compartido) y "
    "solo la lee el código del servidor de esa misma petición o Jackson al serializar. No hay "
    "entrada externa que pueda cambiarla después de validarla."
)
REQUEST_DTOS = (
    "es.construk.authserver.controller.AppBrandingController$BrandingBody",
    "es.construk.authserver.controller.MfaController$Options",
    "es.construk.authserver.data.config.ConfigDocument",
    "es.construk.authserver.data.config.ConfigDocument$AppConfig",
    "es.construk.authserver.data.config.ConfigDocument$GroupConfig",
    "es.construk.authserver.data.config.ConfigDocument$LoginMethodsConfig",
    "es.construk.authserver.data.config.ConfigDocument$MfaPolicyConfig",
    "es.construk.authserver.data.config.ConfigImportResult$MfaImpact",
    "es.construk.authserver.service.AccountActionService$ReturnTarget",
    "es.construk.authserver.service.AdminIdentityProviderService$Input",
    "es.construk.authserver.service.AdminIdentityProviderService$View",
    "es.construk.authserver.service.GroupService$Detail",
    "es.construk.authserver.service.LoginMethodPolicyService$LoginOffer",
    "es.construk.authserver.service.LoginMethodPolicyService$Resolved",
    "es.construk.authserver.service.LoginMethodPolicyService$ScopeView",
    "es.construk.authserver.service.MachineAdminService$GroupView",
    "es.construk.authserver.service.MfaPolicyImpactService$AffectedAccount",
    "es.construk.authserver.service.MfaPolicyImpactService$Impact",
    "es.construk.authserver.service.MfaPolicyService$Plan",
    "es.construk.authserver.service.MfaScopePolicyService$Resolved",
    "es.construk.authserver.service.MfaScopePolicyService$RoleDemand",
    "es.construk.authserver.service.MfaScopePolicyService$ScopeView",
    "es.construk.authserver.service.MfaScopePolicyService$Setting",
    "es.construk.authserver.service.RoleCatalogService$SyncRequest",
    "es.construk.authserver.service.RoleCatalogService$SyncResult",
)
for _dto in REQUEST_DTOS:
    for _type in ("EI_EXPOSE_REP", "EI_EXPOSE_REP2"):
        TRIAGE_BY_CLASS.setdefault(
            (_type, _dto),
            ("DTO_DE_UNA_PETICION", "SIN_IMPACTO_SEGURIDAD_IDENTIFICADO", "Backend/DTO", REQUEST_DTO_RATIONALE),
        )

for _cls, _detail in (
    ("es.construk.authserver.service.FederationHttpClient", "ObjectMapper de Spring"),
    ("es.construk.authserver.service.MfaPolicyImpactService", "repositorios y servicio de políticas de MFA"),
    ("es.construk.authserver.service.MfaPolicyService", "servicios de MFA por correo y de ámbitos"),
    ("es.construk.authserver.web.LoginLockCheckFilter", "servicio de métodos de inicio"),
):
    TRIAGE_BY_FINDING.update(collaborator_findings(_cls, _detail))

_ASCII_COMPARISON = (
    "COMPARACION_ASCII", "SIN_IMPACTO_SEGURIDAD_IDENTIFICADO", "Backend",
    "Se compara con constantes ASCII (esquemas, nombres de método, ámbitos, idioma, booleanos, tipos "
    "de concesión o de contenido) con Locale.ROOT; un plegado Unicode solo puede dar una de esas "
    "constantes, que es justo el valor admitido. No identifica cuentas ni personas.",
)
for _key in (
    ("es.construk.authserver.controller.MfaController", "lambda$choose$1"),
    ("es.construk.authserver.ops.AuditForwardProperties", "<init>"),
    ("es.construk.authserver.security.MfaFactor", "ofMethod"),
    ("es.construk.authserver.service.AccountActionService", "webOrigin"),
    ("es.construk.authserver.service.AdminEmailLoginService", "checked"),
    ("es.construk.authserver.service.AdminEmailMfaService", "checked"),
    ("es.construk.authserver.service.AppBranding", "lang"),
    ("es.construk.authserver.service.AttributeValues", "validate"),
    ("es.construk.authserver.service.FederationHttpClient", "parse"),
    ("es.construk.authserver.service.FederationService", "httpsUri"),
    ("es.construk.authserver.service.MfaPolicyImpactService", "keyOf"),
    ("es.construk.authserver.service.MfaPolicyImpactService", "measure"),
    ("es.construk.authserver.service.SessionSecurityService", "expand"),
    ("es.construk.authserver.service.SessionSecurityService", "lambda$view$1"),
):
    TRIAGE_BY_FINDING[("IMPROPER_UNICODE",) + _key] = _ASCII_COMPARISON

_SESSION_ROTATION = (
    "ROTACION_SESION_VERIFICADA", "REVISADO_CON_CONTROLES", "Backend/IAM",
    "changeSessionId rota el identificador de la sesión al autenticar (fijación de sesión); el "
    "nuevo identificador que devuelve no se necesita porque el contenedor lo envía en la cookie.",
)
TRIAGE_BY_FINDING.update({
    ("IMPROPER_UNICODE", "es.construk.authserver.service.AdminIdentityProviderService", "upsert"): (
        "DOMINIO_VALIDADO", "REVISADO_CON_VALIDACION", "Backend/IAM",
        "El dominio se pasa a minúsculas y después debe cumplir un patrón ASCII de etiquetas DNS "
        "(y medir como máximo 253); un carácter que se pliega fuera de ASCII queda rechazado."),
    ("IMPROPER_UNICODE", "es.construk.authserver.service.FederationService", "adopt"): (
        "CORREO_ASCII", "REVISADO_CON_VALIDACION", "Backend/IAM",
        "Corregido en DA-43: el correo del proveedor debe ser ASCII antes de pasarlo a minúsculas; "
        "el signo Kelvin (U+212A) u otros plegados ya no pueden coincidir con la cuenta o el "
        "dominio de otra persona. FederationServiceTest cubre el caso."),
    ("IMPROPER_UNICODE", "es.construk.authserver.service.ProvisioningService", "applyUserChanges"): (
        "COMPARACION_SIN_EFECTO", "SIN_IMPACTO_SEGURIDAD_IDENTIFICADO", "Backend",
        "Solo decide si la petición intenta cambiar el correo para rechazarla con 409; el correo "
        "guardado no se toma de la petición, así que una coincidencia por plegado no cambia nada."),
    ("IMPROPER_UNICODE", "es.construk.authserver.service.SelfRegistrationService", "request"): (
        "CORREO_CANONICO", "REVISADO_CON_VALIDACION", "Backend/IAM",
        "El enlace se envía a la forma ya pasada a minúsculas y validada con InternetAddress; solo "
        "quien controla ese buzón puede completar el alta."),
    ("CRLF_INJECTION_LOGS", "es.construk.authserver.controller.CspReportController", "report"): (
        "REGISTRO_SANEADO", "REVISADO_CON_CONTROLES", "Backend",
        "La directiva solo puede ser una constante conocida u «other» y el recurso bloqueado se "
        "reduce a esquema y host de un URI válido (sin CR/LF); hay tope de líneas por minuto."),
    ("CRLF_INJECTION_LOGS", "es.construk.authserver.web.CorsRejectionFilter", "doFilterInternal"): (
        "REGISTRO_SANEADO", "REVISADO_CON_CONTROLES", "Backend",
        "Corregido en DA-43: método y ruta pasan por safeMethod/safePath y el origen por printable "
        "(lista de caracteres permitidos, 120 como máximo). CorsRejectionFilterTest lo comprueba."),
    ("CRLF_INJECTION_LOGS", "es.construk.authserver.web.SecurityRefusalLogFilter", "doFilterInternal"): (
        "REGISTRO_SANEADO", "REVISADO_CON_CONTROLES", "Backend",
        "Método por lista ([A-Z]{1,10}), ruta saneada y con segmentos de correo enmascarados, actor "
        "solo si cumple el patrón de sujeto; tope de líneas por minuto."),
    ("SERVLET_HEADER", "es.construk.authserver.config.OpaqueTokenIntrospectorCustom", "presentedWithDPoP"): (
        "COMPARACION_ESTRICTA", "REVISADO_CON_VALIDACION", "Backend/IAM",
        "Solo se mira si Authorization empieza por «DPoP »; el token y la prueba los valida Spring "
        "Security (DPoPAuthenticationProvider)."),
    ("SERVLET_HEADER", "es.construk.authserver.config.SecurityConfig", "lambda$provisionDpopFilter$18"): (
        "COMPARACION_ESTRICTA", "REVISADO_CON_VALIDACION", "Backend/IAM",
        "El selector solo decide qué filtro autentica la petición (/provision con esquema DPoP); la "
        "validación la hacen el introspector y DPoPAuthenticationProvider. MachineAdminApiTest."),
    ("SERVLET_HEADER", "es.construk.authserver.controller.InvitationController", "accept"): (
        "COMPARACION_ESTRICTA", "REVISADO_CON_VALIDACION", "Backend",
        "Accept solo se compara con application/json para elegir JSON o redirección; nunca se refleja."),
    ("SERVLET_HEADER", "es.construk.authserver.web.CorsRejectionFilter", "doFilterInternal"): (
        "REGISTRO_SANEADO", "REVISADO_CON_CONTROLES", "Backend",
        "Origin solo se compara con «null» y se registra filtrado por printable."),
    ("SERVLET_PARAMETER", "es.construk.authserver.controller.DeviceAuthorizationController", "authorize"): (
        "PARAMETROS_VALIDADOS", "REVISADO_CON_VALIDACION", "Backend/IAM",
        "Los parámetros pasan por OAuthParameterFilter (sin repetidos) y el cliente se autentica "
        "antes de usarlos; el servicio valida scope y límites (RFC 8628)."),
    ("SERVLET_PARAMETER", "es.construk.authserver.controller.DeviceAuthorizationController", "token"): (
        "PARAMETROS_VALIDADOS", "REVISADO_CON_VALIDACION", "Backend/IAM",
        "device_code se busca por su resumen tras autenticar al cliente; cualquier otro valor da "
        "el error OAuth genérico."),
    ("SERVLET_QUERY_STRING", "es.construk.authserver.controller.SelfRegistrationController", "confirm"): (
        "QUERY_RECHAZADA", "REVISADO_CON_VALIDACION", "Backend",
        "Una query string se rechaza para que la credencial del enlace no viaje en la URL."),
    ("SERVLET_QUERY_STRING", "es.construk.authserver.controller.SelfRegistrationController", "request"): (
        "QUERY_RECHAZADA", "REVISADO_CON_VALIDACION", "Backend",
        "Una query string se rechaza (404) para que el correo no viaje en la URL."),
    ("RV_RETURN_VALUE_IGNORED_NO_SIDE_EFFECT", "es.construk.authserver.controller.EmailLoginController", "verify"): _SESSION_ROTATION,
    ("RV_RETURN_VALUE_IGNORED_NO_SIDE_EFFECT", "es.construk.authserver.controller.FederationController", "callback"): _SESSION_ROTATION,
    ("RV_RETURN_VALUE_IGNORED_NO_SIDE_EFFECT", "es.construk.authserver.controller.SelfRegistrationController", "signIn"): _SESSION_ROTATION,
    ("NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE", "es.construk.authserver.service.AccountAccessService", "appCode"): (
        "PRECONDICION_VALIDADA", "REVISADO_CON_CONTROLES", "Backend/IAM",
        "Solo se llama después de userId(), que exige un aud con el prefijo de la API de cuenta; "
        "sin él la petición ya se ha rechazado."),
    ("NP_NULL_ON_SOME_PATH_FROM_RETURN_VALUE", "es.construk.authserver.service.DpopProofService", "lambda$sharedReplayCheck$0"): (
        "NULO_RECHAZADO", "REVISADO_CON_CONTROLES", "Backend/IAM",
        "Huella, jti e iat nulos o vacíos se rechazan en la misma condición antes de usarlos."),
    ("REC_CATCH_EXCEPTION", "es.construk.authserver.service.DpopProofService", "thumbprint"): (
        "FALLO_CERRADO", "REVISADO_CON_CONTROLES", "Backend/IAM",
        "Una clave pública mal formada devuelve null y la prueba DPoP se rechaza; ningún error acepta la prueba."),
    ("NP_BOOLEAN_RETURN_NULL", "es.construk.authserver.security.SecurityPolicyService", "ownRequireMfa"): (
        "TRES_ESTADOS", "SIN_IMPACTO_SEGURIDAD_IDENTIFICADO", "Backend",
        "null significa «hereda» y todos los llamadores lo comprueban antes de desempaquetar."),
    ("FE_FLOATING_POINT_EQUALITY", "es.construk.authserver.bff.BffOidcClient", "sessionLimit"): (
        "COMPROBACION_DE_ENTERO", "SIN_IMPACTO_SEGURIDAD_IDENTIFICADO", "Backend",
        "Compara el número con su parte entera para rechazar decimales; es la intención y falla cerrado."),
    ("EQ_DOESNT_OVERRIDE_EQUALS", "es.construk.authserver.config.SecurityUser", "equals"):
        TRIAGE_BY_FINDING[("EQ_DOESNT_OVERRIDE_EQUALS", "es.construk.authserver.config.SecurityUser", "")],
})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("xml", type=Path, help="SpotBugs XML generado por Maven")
    parser.add_argument("--output", type=Path, default=Path("docs/security/static-findings.csv"))
    args = parser.parse_args()

    root = ET.parse(args.xml).getroot()
    fields = ["type", "priority", "category", "class", "source", "line",
              "short_message", "disposition", "status", "owner", "rationale"]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for bug in root.findall("BugInstance"):
            source_line = bug.find("SourceLine")
            class_node = bug.find("Class")
            method_node = bug.find("Method")
            finding_triage = TRIAGE.get(
                bug.get("type"),
                ("PENDIENTE_TRIAGE", "REVISION_DIFERIDA", "Backend",
                 "Regla nueva o sin decisión documentada; revisar manualmente antes de release."),
            )
            finding_key = (
                bug.get("type", ""),
                class_node.get("classname", "") if class_node is not None else "",
                method_node.get("name", "") if method_node is not None else "",
            )
            called = bug.find("Method[@role='METHOD_CALLED']")
            called_key = finding_key + (
                called.get("classname", "") if called is not None else "",
                called.get("name", "") if called is not None else "",
                called.get("signature", "") if called is not None else "",
            )
            disposition, status, owner, rationale = TRIAGE_BY_CALLED_METHOD.get(
                called_key,
                TRIAGE_BY_FINDING.get(
                    finding_key, TRIAGE_BY_CLASS.get(finding_key[:2], finding_triage)
                ),
            )
            writer.writerow({
                "type": bug.get("type", ""),
                "priority": bug.get("priority", ""),
                "category": bug.get("category", ""),
                "class": class_node.get("classname", "") if class_node is not None else "",
                "source": source_line.get("sourcepath", "") if source_line is not None else "",
                "line": source_line.get("start", "") if source_line is not None else "",
                "short_message": bug.findtext("ShortMessage", ""),
                "disposition": disposition,
                "status": status,
                "owner": owner,
                "rationale": rationale,
            })
    print(f"Exported {len(root.findall('BugInstance'))} findings to {args.output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ET.ParseError) as error:
        raise SystemExit(f"Cannot export SpotBugs findings: {error}")
