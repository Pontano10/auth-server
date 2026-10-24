import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "npm_lock_audit", Path(__file__).resolve().parents[1] / "audit_npm_lock.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class NpmLockAuditTest(unittest.TestCase):
    def test_actual_lock_scans_all_resolved_packages_including_scoped_packages(self):
        packages = audit.locked_packages(Path(__file__).resolve().parents[2] / "apps/auth-server/e2e/package-lock.json")
        self.assertGreaterEqual(len(packages), 4)
        self.assertIn(("@playwright/test", "1.64.0"), packages)
        self.assertIn(("oauth4webapi", "3.8.8"), packages)

    def test_incomplete_lock_inventories_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package-lock.json"
            for lock in (
                {"lockfileVersion": 1, "dependencies": {}},
                {"lockfileVersion": 3, "packages": {"": {}}},
                {"lockfileVersion": 3, "packages": {"missing-name": {"version": "1.0.0"}}},
                {"lockfileVersion": 3, "packages": {"node_modules/missing-version": {}}},
            ):
                path.write_text(json.dumps(lock), encoding="utf-8")
                with self.subTest(lock=lock), self.assertRaises(ValueError):
                    audit.locked_packages(path)

    def test_audit_queries_exact_npm_coordinates_and_records_advisories(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package-lock.json"
            path.write_text(json.dumps({
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "fixture"},
                    "node_modules/fixture": {"version": "1.2.3"},
                    "node_modules/@scope/pkg": {"version": "4.5.6"},
                },
            }), encoding="utf-8")

            def response_for(request, timeout):
                queries = json.loads(request.data)["queries"]
                self.assertEqual(45, timeout)
                self.assertTrue(all(query["package"]["ecosystem"] == "npm" for query in queries))
                self.assertEqual({("fixture", "1.2.3"), ("@scope/pkg", "4.5.6")}, {
                    (query["package"]["name"], query["version"]) for query in queries
                })
                return io.BytesIO(json.dumps({"results": [
                    {"vulns": [{"id": "GHSA-test-1234"}]}, {}
                ]}).encode())

            with patch.object(audit.urllib.request, "urlopen", side_effect=response_for):
                report = audit.audit(path)
            self.assertTrue(report["complete"])
            self.assertEqual(2, report["packages_checked"])
            self.assertEqual("GHSA-test-1234", report["findings"][0]["id"])

    def test_incomplete_osv_response_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package-lock.json"
            path.write_text(json.dumps({
                "lockfileVersion": 3,
                "packages": {"": {}, "node_modules/fixture": {"version": "1.2.3"}},
            }), encoding="utf-8")
            with patch.object(audit.urllib.request, "urlopen", return_value=io.BytesIO(b'{"results":[]}')):
                with self.assertRaises(ValueError):
                    audit.audit(path)


if __name__ == "__main__":
    unittest.main()
