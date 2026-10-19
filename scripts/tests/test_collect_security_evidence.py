import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "evidence", Path(__file__).resolve().parents[1] / "collect_security_evidence.py")
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


class EvidenceCollectionTest(unittest.TestCase):
    def test_passkey_browser_requires_both_formats_without_skipped_or_failed_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual("incomplete", evidence.passkey_browser(root)["status"])
            for format in ("opaque", "jwt"):
                (root / f"passkeys-{format}-junit.xml").write_text('<testsuite tests="3" skipped="0" failures="0" errors="0"/>')
            self.assertEqual("passed", evidence.passkey_browser(root)["status"])
            for report in ('<testsuite tests="2" skipped="0" failures="0" errors="0"/>', '<testsuite tests="3" skipped="1" failures="0" errors="0"/>', '<testsuite tests="3" skipped="0" failures="1" errors="0"/>'):
                (root / "passkeys-jwt-junit.xml").write_text(report)
                self.assertEqual("incomplete", evidence.passkey_browser(root)["status"])

    def test_oidc_interop_requires_every_case_both_formats_and_distinct_processes(self):
        import copy
        manifest = evidence.read_json(evidence.ROOT / "config/oidc/interop-cases.json")
        run = dict(status="passed", official_suite="not_run", format="OPAQUE",
                   validators=manifest["validators"], processes=dict(op=10, rp=20, api=30, driver=40),
                   cases=[dict(id=name, passed=True, rejection_type=manifest["required_rejections"].get(name))
                          for name in manifest["required_cases"]],
                    rp_observations=dict(processId=20, counts=[dict(token=1, jwks=1, userinfo=1, discovery=1)] * 4,
                                         backchannel=dict(received=2, terminated=1, duplicates=1, unavailable=1)))
        self.assertEqual("passed", evidence.validate_oidc_interop_report(run)["status"])
        for mutation in ("missing", "duplicate", "failed", "same_process", "missing_validator", "no_http", "wrong_rejection", "no_backchannel", "no_outage"):
            invalid = copy.deepcopy(run)
            if mutation == "missing": invalid["cases"].pop()
            elif mutation == "duplicate": invalid["cases"].append(invalid["cases"][0])
            elif mutation == "failed": invalid["cases"][0]["passed"] = False
            elif mutation == "same_process": invalid["processes"]["rp"] = 10
            elif mutation == "missing_validator": invalid["validators"] = []
            elif mutation == "wrong_rejection":
                next(c for c in invalid["cases"] if c["id"] == "reject-issuer")["rejection_type"] = "ConnectionError"
            elif mutation == "no_backchannel": invalid["rp_observations"]["backchannel"] = {}
            elif mutation == "no_outage": invalid["rp_observations"]["backchannel"]["unavailable"] = 0
            else: invalid["rp_observations"]["counts"] = []
            with self.subTest(mutation=mutation):
                self.assertEqual("failed", evidence.validate_oidc_interop_report(invalid)["status"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "interop.json"
            path.write_text(json.dumps(dict(status="passed", runs=[run])))
            self.assertEqual("failed", evidence.oidc_interop(path)["status"])
            jwt = copy.deepcopy(run)
            jwt["format"] = "JWT"
            path.write_text(json.dumps(dict(status="passed", runs=[run, jwt])))
            self.assertEqual("passed", evidence.oidc_interop(path)["status"])

    def test_requested_oidc_interop_gate_requires_its_report(self):
        result = dict(runner_passed=True, reports_complete=True, secrets={},
                      runner_checks=[dict(check="oidc-interop", exit_code=0)])
        for name in ("server", "postgresql", "library", "server_browser", "portal_unit", "portal_mock", "portal_server"):
            result[name] = dict(status="passed")
        self.assertFalse(evidence.verification_passed(result))
        result["oidc_interop"] = dict(status="not_run")
        self.assertFalse(evidence.verification_passed(result))
        result["oidc_interop"] = dict(status="passed")
        self.assertTrue(evidence.verification_passed(result))

    def test_inventory_tracks_conformance_configuration_changes_without_private_lab_files(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "auth-server"
            configuration = project / "config" / "oidc" / "profile.json"
            configuration.parent.mkdir(parents=True)
            configuration.write_text('{"version":1}')
            private = project / ".tmp" / "lab.private.json"
            private.parent.mkdir()
            private.write_text('{"secret":"fixture"}')
            first = evidence.source_inventory([project])
            self.assertEqual(1, len(first))
            self.assertEqual("profile.json", Path(first[0]["path"]).name)
            configuration.write_text('{"version":2}')
            second = evidence.source_inventory([project])
            self.assertNotEqual(first[0]["sha256"], second[0]["sha256"])

    def test_requested_browser_gate_requires_its_report(self):
        for check, report in (("server-browser", "server_browser"),
                              ("portal-e2e-server", "portal_server"),
                              ("portal-e2e-server-jwt", "portal_server_jwt"),
                              ("oidc-official", "oidc_official"),
                              ("server-browser", "independent_consumer")):
            with self.subTest(check=check):
                result = dict(runner_passed=True, reports_complete=True, secrets={},
                              runner_checks=[dict(check=check, exit_code=0)])
                for name in ("server", "postgresql", "library", "server_browser", "portal_unit", "portal_mock", "portal_server", "portal_server_jwt", "independent_consumer", "oidc_official"):
                    result[name] = dict(status="passed")
                result[report]["status"] = "not_run"
                self.assertFalse(evidence.verification_passed(result))
                result[report]["status"] = "passed"
                self.assertTrue(evidence.verification_passed(result))

    def test_inventory_includes_the_canonical_database_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "auth-server"
            schema = project / "db/schema.sql"
            schema.parent.mkdir(parents=True)
            schema.write_text("create table fixture(id integer);")
            first = evidence.source_inventory([project])
            self.assertEqual(1, len(first))
            self.assertTrue(first[0]["path"].replace("\\", "/").endswith("db/schema.sql"))
            schema.write_text("create table fixture(id bigint);")
            self.assertNotEqual(first[0]["sha256"], evidence.source_inventory([project])[0]["sha256"])

    def test_missing_required_database_report_blocks_verification(self):
        result = dict(runner_passed=True, reports_complete=True, secrets={},
                      runner_checks=[dict(check="postgresql", exit_code=0)])
        for name in ("server", "postgresql", "library", "server_browser", "portal_unit", "portal_mock", "portal_server", "portal_server_jwt", "independent_consumer"):
            result[name] = dict(status="passed")
        result["postgresql"]["status"] = "not_run"
        self.assertFalse(evidence.verification_passed(result))
        result["postgresql"]["status"] = "passed"
        self.assertTrue(evidence.verification_passed(result))

    def test_missing_or_entirely_skipped_tests_are_not_successes(self):
        self.assertEqual("not_run", evidence.junit([])["status"])
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "TEST-fixture.xml"
            report.write_text('<testsuite tests="3" skipped="3" failures="0" errors="0"/>')
            self.assertEqual("not_run", evidence.junit([report])["status"])
            report.write_text('<testsuite tests="3" skipped="0" failures="1" errors="0"/>')
            self.assertEqual("failed", evidence.junit([report])["status"])

    def test_independent_consumer_requires_distinct_processes_and_all_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "consumer.json"
            report = dict(independentProcess=True, opProcessId=999, workerProcessId=1000,
                          validator="oauth4webapi@3.8.8", tests=[
                              dict(name=f"case-{i}", passed=True, consumerProcessId=i + 10) for i in range(11)])
            path.write_text(json.dumps(report))
            self.assertEqual("passed", evidence.independent_consumer(path)["status"])
            report["tests"][0]["consumerProcessId"] = 999
            path.write_text(json.dumps(report))
            self.assertEqual("failed", evidence.independent_consumer(path)["status"])
            report["tests"][0]["consumerProcessId"] = 10
            report["tests"][0]["passed"] = False
            path.write_text(json.dumps(report))
            self.assertEqual("failed", evidence.independent_consumer(path)["status"])
            report["tests"] = []
            path.write_text(json.dumps(report))
            self.assertEqual("failed", evidence.independent_consumer(path)["status"])

    def test_jwt_browser_failure_cannot_hide_behind_opaque_success(self):
        result = dict(runner_passed=True, reports_complete=True, secrets={},
                      runner_checks=[dict(check="portal-e2e-server-jwt", exit_code=0)])
        for name in ("server", "postgresql", "library", "server_browser", "portal_unit", "portal_mock", "portal_server"):
            result[name] = dict(status="passed")
        self.assertFalse(evidence.verification_passed(result))
        result["portal_server_jwt"] = dict(status="failed")
        self.assertFalse(evidence.verification_passed(result))
        result["portal_server_jwt"] = dict(status="passed")
        self.assertTrue(evidence.verification_passed(result))

    def test_browser_startup_error_is_failure_even_when_no_tests_ran(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "playwright.json"
            report.write_text(json.dumps(dict(stats=dict(expected=0, unexpected=0),
                                             errors=[dict(message="Startup failed")])))
            self.assertEqual("failed", evidence.playwright(report)["status"])

    def test_extracted_portal_sources_are_inventoried_without_old_nx_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            portal = Path(directory) / "portal-admin"
            source = portal / "src/app/auth/session.ts"
            source.parent.mkdir(parents=True)
            source.write_text("export const fixture = true;", encoding="utf-8")
            paths = evidence.source_inventory([portal])
            self.assertEqual(1, len(paths))
            self.assertEqual("portal-admin/src/app/auth/session.ts", paths[0]["path"].replace("\\", "/"))
            self.assertEqual(64, len(paths[0]["sha256"]))


if __name__ == "__main__":
    unittest.main()
