import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from ci_scope import scope  # noqa: E402


def on(result):
    return sorted(name for name, value in result.items() if value)


class CiScopeTest(unittest.TestCase):
    def test_documentation_needs_no_job(self):
        files = ["docs/OPERATIONS.md", "README.md", "tests/e2e/README.md", "apps/portal-admin/docs/x.md", "docs/img/logo.png", "CHANGELOG.md"]
        self.assertEqual([], on(scope(files)))

    def test_each_area_turns_on_only_its_jobs(self):
        self.assertEqual(["code", "server"], on(scope(["apps/auth-server/src/main/java/A.java"])))
        self.assertEqual(["code", "server"], on(scope(["apps/auth-server/db/schema.sql", "docs/x.md"])))
        self.assertEqual(["code", "sdk"], on(scope(["libs/auth-rs-lib/pom.xml"])))
        self.assertEqual(["code", "sdk"], on(scope(["test-apps/resource-server/src/A.java"])))
        self.assertEqual(["code", "portal"], on(scope(["apps/portal-admin/src/styles.css"])))
        self.assertEqual(["code", "e2e"], on(scope(["tests/e2e/specs/portal/auth.spec.ts"])))
        self.assertEqual(["code", "e2e"], on(scope(["scripts/verify_browser.sh"])))
        self.assertEqual(["code", "e2e", "portal"], on(scope(["package-lock.json"])))
        self.assertEqual(["code"], on(scope(["deploy/monitoring/alerts.yml"])))

    def test_areas_add_up(self):
        files = ["apps/portal-admin/src/a.ts", "libs/auth-rs-lib/src/A.java"]
        self.assertEqual(["code", "portal", "sdk"], on(scope(files)))

    def test_an_unknown_path_runs_everything(self):
        everything = ["code", "e2e", "portal", "sdk", "server"]
        self.assertEqual(everything, on(scope([".github/workflows/verify.yml"])))
        self.assertEqual(everything, on(scope(["scripts/monorepo.mjs"])))
        self.assertEqual(everything, on(scope(["deploy/vps/compose.yaml"])))
        self.assertEqual(everything, on(scope(["docs/a.md", "something/new.txt"])))

    def test_empty_input_is_documentation_only(self):
        self.assertEqual([], on(scope([])))


if __name__ == "__main__":
    unittest.main()
