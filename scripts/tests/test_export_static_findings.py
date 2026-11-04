import csv
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
EXPORTER = ROOT / "scripts" / "export_static_findings.py"


class ExportStaticFindingsTest(unittest.TestCase):
    def test_passkey_session_rotation_review_matches_only_the_called_method(self):
        report = ET.Element("BugCollection")
        controller = "es.construk.authserver.controller.PasskeyLoginController"
        for called in ("changeSessionId", "otherMethod"):
            bug = ET.SubElement(report, "BugInstance", type="RV_RETURN_VALUE_IGNORED_NO_SIDE_EFFECT", priority="2", category="STYLE")
            ET.SubElement(bug, "Class", classname=controller)
            ET.SubElement(bug, "Method", classname=controller, name="verify")
            ET.SubElement(bug, "Method", role="METHOD_CALLED", classname="jakarta.servlet.http.HttpServletRequest", name=called, signature="()Ljava/lang/String;")
            ET.SubElement(bug, "SourceLine", sourcepath="PasskeyLoginController.java", start="72")
        with tempfile.TemporaryDirectory() as directory:
            xml_path = Path(directory) / "spotbugs.xml"
            csv_path = Path(directory) / "findings.csv"
            ET.ElementTree(report).write(xml_path, encoding="utf-8", xml_declaration=True)
            subprocess.run([sys.executable, str(EXPORTER), str(xml_path), "--output", str(csv_path)], cwd=ROOT, check=True, capture_output=True, text=True)
            with csv_path.open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))
        self.assertEqual("REVISADO_CON_CONTROLES", rows[0]["status"])
        self.assertEqual("REVISION_DIFERIDA", rows[1]["status"])

    def test_hibp_sha1_review_is_narrowly_scoped_to_the_required_range_hash(self):
        report = ET.Element("BugCollection")
        class_name = "es.construk.authserver.security.BreachedPasswordChecker"
        for method_name in ("sha1", "otherDigest"):
            bug = ET.SubElement(
                report,
                "BugInstance",
                type="WEAK_MESSAGE_DIGEST_SHA1",
                priority="2",
                category="SECURITY",
            )
            ET.SubElement(bug, "ShortMessage").text = "SHA-1 is a weak hash function"
            ET.SubElement(bug, "Class", classname=class_name)
            ET.SubElement(
                bug,
                "Method",
                classname=class_name,
                name=method_name,
                signature="(Ljava/lang/String;)Ljava/lang/String;",
            )
            ET.SubElement(
                bug,
                "SourceLine",
                sourcepath="BreachedPasswordChecker.java",
                start="74",
            )

        with tempfile.TemporaryDirectory() as directory:
            xml_path = Path(directory) / "spotbugs.xml"
            csv_path = Path(directory) / "findings.csv"
            ET.ElementTree(report).write(xml_path, encoding="utf-8", xml_declaration=True)
            subprocess.run(
                [sys.executable, str(EXPORTER), str(xml_path), "--output", str(csv_path)],
                cwd=ROOT,
                check=True,
                capture_output=True,
                text=True,
            )
            with csv_path.open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))

        self.assertEqual("REVISADO_CON_CONTROLES", rows[0]["status"])
        self.assertEqual("HIBP_PROTOCOL_SHA1", rows[0]["disposition"])
        self.assertIn("httpRangeRequestSendsOnlyTheFiveCharacterHashPrefixAndEnablesPadding", rows[0]["rationale"])
        self.assertEqual("REVISION_DIFERIDA", rows[1]["status"])
        self.assertEqual("PENDIENTE_TRIAGE", rows[1]["disposition"])

    def test_immutable_dto_overrides_are_narrow_and_unknown_findings_stay_open(self):
        report = ET.Element("BugCollection")
        findings = (
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.bff.BffHttp$Response",
                "headers",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.config.ConfigDocument",
                "apps",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.config.ConfigDocument",
                "apps",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.response.ClientResponse",
                "allowedClaims",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.internal.TokenIntrospectionResult",
                "claims",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.internal.TokenIntrospectionResult",
                "scopesList",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.internal.TokenIntrospectionResult",
                "authorities",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.util.OidcClaimsRequest$Request",
                "idToken",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.util.OidcClaimsRequest$Request",
                "idTokenQualifiers",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.util.OidcClaimsRequest$Request",
                "userInfoQualifiers",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.response.AdminUserDetailsResponse",
                "rolesByApp",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.response.AdminUserDetailsResponse",
                "appStates",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.response.AppRolesResponse",
                "roles",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.response.SessionSecurityResponse",
                "improvements",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.response.SessionSecurityResponse",
                "improvements",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.response.SessionSecurityResponse",
                "warnings",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.response.SessionSecurityResponse",
                "warnings",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.service.SecurityInsightsService$Locks",
                "blockedUsers",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.service.SecurityInsightsService$Locks",
                "blockedUsers",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.service.SecurityInsightsService$Locks",
                "appLocks",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.service.SecurityInsightsService$Locks",
                "appLocks",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.service.SecurityInsightsService$FailedAttempts",
                "byReason",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.service.SecurityInsightsService$FailedAttempts",
                "byReason",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.service.SecurityInsightsService$FailedAttempts",
                "items",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.service.SecurityInsightsService$FailedAttempts",
                "items",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.service.SecurityInsightsService$LogoutDeliveries",
                "items",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.service.SecurityInsightsService$LogoutDeliveries",
                "items",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.service.ActivityInsightsService$Activity",
                "series",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.service.ActivityInsightsService$Activity",
                "series",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.service.ActivityInsightsService$Activity",
                "attention",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.service.ActivityInsightsService$Activity",
                "attention",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.request.AppAdminUsersUpdateRequest",
                "userIds",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.request.AppAdminUsersUpdateRequest",
                "userIds",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.request.ClientAudiencesUpdateRequest",
                "audienceIds",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.request.ClientAudiencesUpdateRequest",
                "audienceIds",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.request.EndpointPolicyRolesRequest",
                "roles",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.request.EndpointPolicyRolesRequest",
                "roles",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.request.ProvisionUserRequest",
                "roles",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.request.ProvisionUserRequest",
                "roles",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.request.UserRolesUpdateRequest",
                "roles",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.request.UserRolesUpdateRequest",
                "roles",
            ),
            ("EI_EXPOSE_REP", "es.construk.authserver.data.response.AdminMeResponse", "authorities"),
            ("EI_EXPOSE_REP2", "es.construk.authserver.data.response.AdminMeResponse", "authorities"),
            ("EI_EXPOSE_REP", "es.construk.authserver.data.response.ConsentResponse", "scopes"),
            ("EI_EXPOSE_REP2", "es.construk.authserver.data.response.ConsentResponse", "scopes"),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.response.CoordinateCardGenerateResponse",
                "cells",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.response.CoordinateCardGenerateResponse",
                "cells",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.response.EndpointPolicyResponse",
                "roles",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.response.EndpointPolicyResponse",
                "roles",
            ),
            ("EI_EXPOSE_REP", "es.construk.authserver.data.response.PagedResponse", "items"),
            ("EI_EXPOSE_REP2", "es.construk.authserver.data.response.PagedResponse", "items"),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.response.ProvisionUserDetailsResponse",
                "roles",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.response.ProvisionUserDetailsResponse",
                "roles",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.response.ProvisionUserResponse",
                "roles",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.response.ProvisionUserResponse",
                "roles",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.response.ProvisionUserSummaryResponse",
                "roles",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.response.ProvisionUserSummaryResponse",
                "roles",
            ),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.response.SecurityRuleDto",
                "authorities",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.data.response.SecurityRuleDto",
                "authorities",
            ),
            ("EI_EXPOSE_REP", "es.construk.authserver.data.response.SessionResponse", "scopes"),
            ("EI_EXPOSE_REP2", "es.construk.authserver.data.response.SessionResponse", "scopes"),
            ("EI_EXPOSE_REP", "es.construk.authserver.data.response.UserSummaryResponse", "roles"),
            ("EI_EXPOSE_REP2", "es.construk.authserver.data.response.UserSummaryResponse", "roles"),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.service.PersonalDataService$Photo",
                "data",
            ),
            (
                "EI_EXPOSE_REP2",
                "es.construk.authserver.service.PersonalDataService$Photo",
                "data",
            ),
            ("EI_EXPOSE_REP", "es.construk.authserver.OtherResponse", "values"),
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.data.config.ConfigDocument$Unknown",
                "values",
            ),
            ("NEW_RULE", "es.construk.authserver.OtherResponse", "unknown"),
        )
        for finding_type, class_name, method_name in findings:
            bug = ET.SubElement(
                report,
                "BugInstance",
                type=finding_type,
                priority="2",
                category="SECURITY",
            )
            ET.SubElement(bug, "ShortMessage").text = "Mutable representation"
            ET.SubElement(bug, "Class", classname=class_name)
            ET.SubElement(
                bug,
                "Method",
                classname=class_name,
                name=method_name,
                signature="()Ljava/util/Map;",
            )
            ET.SubElement(
                bug,
                "SourceLine",
                sourcepath="Example.java",
                start="26",
            )

        with tempfile.TemporaryDirectory() as directory:
            xml_path = Path(directory) / "spotbugs.xml"
            csv_path = Path(directory) / "findings.csv"
            ET.ElementTree(report).write(xml_path, encoding="utf-8", xml_declaration=True)
            subprocess.run(
                [sys.executable, str(EXPORTER), str(xml_path), "--output", str(csv_path)],
                cwd=ROOT,
                check=True,
                capture_output=True,
                text=True,
            )
            with csv_path.open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))

        self.assertEqual("REVISADO_CON_INMUTABILIDAD", rows[0]["status"])
        self.assertEqual("COPIA_INMUTABLE_VERIFICADA", rows[0]["disposition"])
        for row in rows[1:4]:
            self.assertEqual("REVISADO_CON_INMUTABILIDAD", row["status"])
            self.assertEqual("COPIA_INMUTABLE_VERIFICADA", row["disposition"])
        for row in rows[4:7]:
            self.assertEqual("REVISADO_CON_INMUTABILIDAD", row["status"])
            self.assertEqual("COPIA_INMUTABLE_VERIFICADA", row["disposition"])
            self.assertIn("TokenIntrospectionResultTest", row["rationale"])
        for row in rows[7:10]:
            self.assertEqual("REVISADO_CON_INMUTABILIDAD", row["status"])
            self.assertEqual("COPIA_INMUTABLE_VERIFICADA", row["disposition"])
            self.assertIn("OidcClaimsRequestTest", row["rationale"])
        for row in rows[10:13]:
            self.assertEqual("REVISADO_CON_INMUTABILIDAD", row["status"])
            self.assertEqual("COPIA_INMUTABLE_VERIFICADA", row["disposition"])
            self.assertIn("AdminUserDetailsResponseTest", row["rationale"])
        for row in rows[13:17]:
            self.assertEqual("REVISADO_CON_INMUTABILIDAD", row["status"])
            self.assertEqual("COPIA_INMUTABLE_VERIFICADA", row["disposition"])
            self.assertIn("SessionSecurityResponseTest", row["rationale"])
        for row in rows[17:27]:
            self.assertEqual("REVISADO_CON_INMUTABILIDAD", row["status"])
            self.assertEqual("COPIA_INMUTABLE_VERIFICADA", row["disposition"])
            self.assertIn("SecurityInsightsResponseCollectionsTest", row["rationale"])
        for row in rows[27:31]:
            self.assertEqual("REVISADO_CON_INMUTABILIDAD", row["status"])
            self.assertEqual("COPIA_INMUTABLE_VERIFICADA", row["disposition"])
            self.assertIn("ActivityInsightsResponseCollectionsTest", row["rationale"])
        for row in rows[31:41]:
            self.assertEqual("REVISADO_CON_INMUTABILIDAD", row["status"])
            self.assertEqual("COPIA_INMUTABLE_VERIFICADA", row["disposition"])
            self.assertIn("AdminRequestCollectionsTest", row["rationale"])
        for row in rows[41:63]:
            self.assertEqual("REVISADO_CON_INMUTABILIDAD", row["status"])
            self.assertEqual("COPIA_INMUTABLE_VERIFICADA", row["disposition"])
            self.assertIn("AdminResponseCollectionsTest", row["rationale"])
        for row in rows[63:65]:
            self.assertEqual("REVISADO_CON_INMUTABILIDAD", row["status"])
            self.assertEqual("COPIA_INMUTABLE_VERIFICADA", row["disposition"])
            self.assertIn("PersonalDataPhotoTest", row["rationale"])
        for row in rows[65:67]:
            self.assertEqual("REVISION_DIFERIDA", row["status"])
            self.assertEqual("ESTADO_MUTABLE", row["disposition"])
        self.assertEqual("REVISION_DIFERIDA", rows[67]["status"])
        self.assertEqual("PENDIENTE_TRIAGE", rows[67]["disposition"])


    def test_injected_collaborators_are_reviewed_only_for_constructors(self):
        report = ET.Element("BugCollection")
        for method in ("<init>", "getJson"):
            bug = ET.SubElement(
                report, "BugInstance", type="EI_EXPOSE_REP2", priority="2", category="MALICIOUS_CODE"
            )
            ET.SubElement(bug, "Class", classname="es.construk.authserver.security.EncryptedJsonCodec")
            ET.SubElement(bug, "Method", name=method)
            ET.SubElement(bug, "SourceLine", sourcepath="x.java", start="1")
        with tempfile.TemporaryDirectory() as directory:
            xml_path = Path(directory) / "spotbugs.xml"
            csv_path = Path(directory) / "findings.csv"
            ET.ElementTree(report).write(xml_path, encoding="utf-8", xml_declaration=True)
            subprocess.run(
                [sys.executable, str(EXPORTER), str(xml_path), "--output", str(csv_path)],
                cwd=ROOT, check=True, capture_output=True, text=True,
            )
            with csv_path.open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))
        self.assertEqual("COLABORADOR_INYECTADO", rows[0]["disposition"])
        self.assertEqual("REVISION_DIFERIDA", rows[1]["status"])


if __name__ == "__main__":
    unittest.main()
