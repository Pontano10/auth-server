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

TRIAGE_BY_FINDING = {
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
                called_key, TRIAGE_BY_FINDING.get(finding_key, finding_triage)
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
