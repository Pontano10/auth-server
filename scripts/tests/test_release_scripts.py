from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]


def run(*args):
    return subprocess.run([str(ROOT / "scripts" / args[0]), *args[1:]], check=True, capture_output=True, text=True).stdout


class ReleaseScriptsTest(unittest.TestCase):
    def test_project_version_is_semantic(self):
        self.assertRegex(run("project_version.sh").strip(), r"^\d+\.\d+\.\d+(-SNAPSHOT)?$")

    def test_changelog_has_a_section_for_the_current_version(self):
        version = re.sub(r"-SNAPSHOT$", "", run("project_version.sh").strip())
        notes = run("changelog_section.sh", version)
        self.assertTrue(notes.strip())
        self.assertNotIn("## ", notes)

    def test_unknown_version_has_no_notes(self):
        self.assertEqual("", run("changelog_section.sh", "999.0.0"))


if __name__ == "__main__":
    unittest.main()
