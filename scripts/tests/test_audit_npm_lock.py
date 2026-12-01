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
        root = Path(__file__).resolve().parents[2]
        packages = audit.locked_packages(root / "package-lock.json")
        self.assertGreaterEqual(len(packages), 4)
        e2e = json.loads((root / "tests" / "e2e" / "package.json").read_text(encoding="utf-8"))
        dependencies = {**e2e.get("dependencies", {}), **e2e.get("devDependencies", {})}
        for name in ("@playwright/test", "oauth4webapi"):
            self.assertIn((name, dependencies[name]), packages)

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

    def test_exceptions_accept_only_the_named_advisory_package_and_versions_until_expiry(self):
        entry = {"id": "GHSA-fc5q-39xc-vjpf", "ecosystem": "npm", "packages": ["picomatch"],
                 "maxVersion": "4.0.7", "expires": "2026-12-17"}
        finding = {"package": "picomatch", "version": "4.0.7", "id": "GHSA-fc5q-39xc-vjpf"}
        self.assertIs(entry, audit.accepted_by(finding, [entry]))
        self.assertIsNone(audit.accepted_by({**finding, "version": "4.0.8"}, [entry]))
        self.assertIsNone(audit.accepted_by({**finding, "package": "minimatch"}, [entry]))
        self.assertIsNone(audit.accepted_by({**finding, "id": "GHSA-other"}, [entry]))
        self.assertIs(entry, audit.accepted_by({**finding, "id": "CVE-X"}, [entry], ["GHSA-fc5q-39xc-vjpf"]))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exceptions.json"
            path.write_text(json.dumps({"exceptions": [entry, {"id": "broken"}]}), encoding="utf-8")
            import datetime
            self.assertEqual([entry], audit.load_exceptions(path, datetime.date(2026, 12, 17)))
            self.assertEqual([], audit.load_exceptions(path, datetime.date(2026, 12, 18)))
            self.assertEqual([], audit.load_exceptions(Path(directory) / "missing.json"))

    def test_accepted_findings_are_reported_apart_and_do_not_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package-lock.json"
            path.write_text(json.dumps({"lockfileVersion": 3, "packages": {
                "": {"name": "fixture"}, "node_modules/picomatch": {"version": "4.0.7"}}}),
                encoding="utf-8")
            entry = {"id": "GHSA-fc5q-39xc-vjpf", "ecosystem": "npm", "packages": ["picomatch"],
                     "maxVersion": "4.0.7", "expires": "2999-01-01", "decision": "test"}
            body = io.BytesIO(json.dumps({"results": [{"vulns": [{"id": "GHSA-fc5q-39xc-vjpf"}]}]}).encode())
            with patch.object(audit.urllib.request, "urlopen", return_value=body):
                report = audit.audit(path, exceptions=[entry])
            self.assertEqual([], report["findings"])
            self.assertEqual("picomatch", report["accepted"][0]["package"])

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
