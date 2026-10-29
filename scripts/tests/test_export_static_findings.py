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
    def test_immutable_response_override_is_narrow_and_unknown_rules_stay_open(self):
        report = ET.Element("BugCollection")
        findings = (
            (
                "EI_EXPOSE_REP",
                "es.construk.authserver.bff.BffHttp$Response",
                "headers",
            ),
            ("EI_EXPOSE_REP", "es.construk.authserver.OtherResponse", "values"),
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
        self.assertEqual("REVISION_DIFERIDA", rows[1]["status"])
        self.assertEqual("ESTADO_MUTABLE", rows[1]["disposition"])
        self.assertEqual("REVISION_DIFERIDA", rows[2]["status"])
        self.assertEqual("PENDIENTE_TRIAGE", rows[2]["disposition"])


if __name__ == "__main__":
    unittest.main()
