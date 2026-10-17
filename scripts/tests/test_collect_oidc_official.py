import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    "official_collection", Path(__file__).resolve().parents[1] / "collect_oidc_official.py")
official = importlib.util.module_from_spec(spec)
spec.loader.exec_module(official)


class OfficialCollectionTest(unittest.TestCase):
    def fixture(self):
        profile = official.read(official.ROOT / "config/oidc/conformance-profile.json")
        lock = official.read(official.ROOT / "config/oidc/conformance-suite.lock.json")
        plans = []
        for settings, plan in zip(profile["plans"], lock["plans"]):
            modules = []
            for module in plan["modules"]:
                if module["name"] in profile["static_client_exclusions"]:
                    continue
                modules.append(dict(name=module["name"], id=module["name"],
                                    variant=dict(settings["variant"], **module["fixed_variant"]),
                                    status="FINISHED", result="PASSED"))
            plans.append(dict(name=plan["name"], variant=settings["variant"], modules=modules,
                              applicable_modules=copy.deepcopy(modules)))
        return dict(revision=lock["revision"], official_suite="executed", completed=True,
                    processes=dict(op=10, suite=20, driver=30),
                    accepted=True, certification="not_requested", access_token_format="OPAQUE",
                    plans=plans), profile, lock

    def test_missing_duplicate_wrong_variant_failed_or_partial_results_are_rejected(self):
        report, profile, lock = self.fixture()
        self.assertTrue(official.validate(report, profile, lock))
        for mutation in ("missing", "duplicate", "failed", "interrupted", "variant", "partial", "review", "skip", "harness"):
            bad = copy.deepcopy(report)
            module = bad["plans"][0]["modules"][0]
            if mutation == "missing": bad["plans"][0]["modules"].pop()
            elif mutation == "duplicate": bad["plans"][0]["modules"].append(module)
            elif mutation == "failed": module["result"] = "FAILED"
            elif mutation == "interrupted": module["status"] = "INTERRUPTED"
            elif mutation == "variant": module["variant"]["response_type"] = "token"
            elif mutation == "partial": bad["official_suite"] = "partial"
            elif mutation == "review": module["result"] = "REVIEW"
            elif mutation == "skip": module.update(status="RUNNING", result="SKIPPED")
            else: module["harness_error"] = "Browser timed out"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                official.validate(bad, profile, lock)

    def test_warning_skip_and_review_remain_explicit(self):
        report, profile, lock = self.fixture()
        modules = report["plans"][0]["modules"]
        modules[0]["result"] = "WARNING"
        # Upstream fireTestSkipped finishes the module; SKIPPED is a result, not a status.
        modules[1].update(status="FINISHED", result="SKIPPED")
        modules[2].update(result="REVIEW", browser_evidence=[dict(sha256="a" * 64)])
        self.assertTrue(official.validate(report, profile, lock))


if __name__ == "__main__":
    unittest.main()
