import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location(
    "conformance_preparation", Path(__file__).resolve().parents[1] / "prepare_oidc_conformance.py")
preparation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preparation)


class ConformancePreparationTest(unittest.TestCase):
    def setUp(self):
        self.profile = preparation.read_json(preparation.CONFIG / "conformance-profile.json")
        self.lock = preparation.read_json(preparation.CONFIG / "conformance-suite.lock.json")

    def test_every_official_module_has_exactly_one_requirement(self):
        result = preparation.validate_catalogue(self.profile, self.lock)
        self.assertEqual(39, result["modules"])
        self.assertEqual(2, result["plans"])
        for mutation in ("missing", "duplicate", "unknown", "variant"):
            profile = copy.deepcopy(self.profile)
            if mutation == "missing":
                profile["requirements"].pop()
            elif mutation == "duplicate":
                profile["requirements"][0]["modules"].append("OIDCCServerTest")
            elif mutation == "unknown":
                profile["requirements"][0]["modules"].append("UnknownModule")
            else:
                profile["plans"][0]["module_overrides"]["OIDCCServerTestClientSecretPost"] = {}
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                preparation.validate_catalogue(profile, self.lock)

    def test_profile_cannot_silently_switch_to_dynamic_or_drop_a_plan(self):
        self.profile["plans"][0]["variant"]["client_registration"] = "dynamic_client"
        with self.assertRaises(ValueError):
            preparation.validate_catalogue(self.profile, self.lock)
        self.profile["plans"].pop()
        with self.assertRaises(ValueError):
            preparation.validate_catalogue(self.profile, self.lock)

    def test_https_urls_reject_ambiguous_inputs(self):
        preparation.https_base("https://127.0.0.1:18443/auth-server", loopback=True, context=True)
        preparation.https_base("https://www.certification.openid.net")
        for value in ("http://127.0.0.1:8443", "https://user:secret@host", "https://host/",
                      "https://host?x=1", "https://host#fragment", "https://host:65536",
                      "https://host\\@other", "https://host\n", "https://host/path"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                preparation.https_base(value)
        with self.assertRaises(ValueError):
            preparation.https_base("https://example.test/auth-server", loopback=True, context=True)

    def test_config_plan_api_omits_variants_already_fixed_by_the_suite(self):
        preparation.validate_catalogue(self.profile, self.lock)
        config = self.profile["plans"][1]
        self.assertEqual({}, config["api_variant"])
        config["api_variant"] = dict(config["variant"])
        with self.assertRaisesRegex(ValueError, "fixed by the official plan"):
            preparation.validate_catalogue(self.profile, self.lock)

    def test_private_files_cannot_escape_tmp_or_overwrite_an_existing_directory(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(preparation, "ROOT", Path(directory)):
            for path in (Path(directory), Path(directory) / "config", Path(directory) / ".tmp"):
                with self.assertRaises(ValueError):
                    preparation.private_directory(path, create=True)
            child = preparation.private_directory(Path(directory) / ".tmp" / "lab", create=True)
            with self.assertRaises(FileExistsError):
                preparation.private_directory(child, create=True)

    def test_template_values_are_json_data_and_all_placeholders_are_required(self):
        result = preparation.render_template({"value": "${VALUE}"}, {"VALUE": 'a"\\\n${OTHER}'})
        self.assertEqual('a"\\\n${OTHER}', result["value"])
        with self.assertRaises(ValueError):
            preparation.render_template({"value": "${MISSING}"}, {})

    def test_source_drift_and_wrong_revision_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.java"
            source.write_bytes(b"first\r\n")
            lock = {"revision": "a" * 40, "source_files": [{"path": "source.java", "sha256_lf": preparation.digest(source)}]}
            with mock.patch.object(preparation.subprocess, "run") as run:
                run.return_value.stdout = "a" * 40
                self.assertEqual(1, preparation.verify_source(directory, lock)["files_checked"])
                source.write_text("changed")
                with self.assertRaises(ValueError):
                    preparation.verify_source(directory, lock)
                run.return_value.stdout = "b" * 40
                with self.assertRaises(ValueError):
                    preparation.verify_source(directory, lock)

    def test_preparation_does_not_claim_suite_execution_or_expose_secrets(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(preparation, "ROOT", Path(directory)), \
                mock.patch.object(preparation.shutil, "which", return_value="keytool"), \
                mock.patch.object(preparation.subprocess, "run") as run:
            output = Path(directory) / ".tmp" / "lab"
            report = preparation.prepare(output, "https://localhost:8443", port=18443, alias="test-lab")
            lab = preparation.read_json(output / "lab.private.json")
            self.assertEqual("not_run", report["official_suite"])
            self.assertEqual("not_requested", report["certification"])
            self.assertTrue(all(plan["status"] == "not_run" for plan in report["plans"]))
            self.assertEqual(3, sum(bool(c["client_secret"]) for c in lab["clients"]))
            self.assertEqual(1, sum(c["require_pkce"] for c in lab["clients"]))
            request = preparation.read_json(output / "oidcc-config-certification-test-plan.request.private.json")
            self.assertEqual({}, request["variant"])
            for secret in (lab["password"], lab["pepper"], lab["keystore_password"],
                           *(c["client_secret"] for c in lab["clients"] if c["client_secret"])):
                self.assertNotIn(secret, str(report))
                self.assertNotIn(secret, str([call.args for call in run.call_args_list]))

    def test_interop_registration_does_not_give_the_rp_op_database_or_encryption_secrets(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(preparation, "ROOT", Path(directory)), \
                mock.patch.object(preparation.shutil, "which", return_value="keytool"), \
                mock.patch.object(preparation.subprocess, "run"):
            output = Path(directory) / ".tmp" / "lab"
            preparation.prepare(output, "https://localhost:18444", port=18443, alias="interop-lab", interop=True)
            producer = preparation.read_json(output / "lab.private.json")
            consumer = preparation.read_json(output / "rp.private.json")
            for name in ("database_password", "pepper", "key_encryption_key", "password", "username"):
                self.assertNotIn(name, consumer)
                self.assertNotIn(producer[name], str(consumer))
            self.assertEqual(producer["clients"], consumer["clients"])
            with self.assertRaises(ValueError):
                preparation.prepare(Path(directory) / ".tmp" / "rejected", "https://external.example.test", interop=True)
            self.assertFalse((Path(directory) / ".tmp" / "rejected").exists())


if __name__ == "__main__":
    unittest.main()
