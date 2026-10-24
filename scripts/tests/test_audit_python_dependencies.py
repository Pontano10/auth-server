import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("python_audit", Path(__file__).resolve().parents[1] / "audit_python_dependencies.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class PythonLockTest(unittest.TestCase):
    def test_actual_rp_lock_has_exact_versions_and_hashes(self):
        packages = audit.locked_packages(Path(__file__).resolve().parents[2] / "apps/auth-server/e2e/rp/requirements.lock")
        self.assertEqual(10, len(packages))
        self.assertIn({"name": "Authlib", "version": "1.9.1"}, packages)

    def test_unpinned_hashless_and_duplicate_dependencies_are_rejected(self):
        valid = "Example==1.0\n    --hash=sha256:" + "a" * 64 + "\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "requirements.lock"
            for text in ("Example>=1.0", "Example==1.0", valid + valid, ""):
                path.write_text(text)
                with self.subTest(text=text), self.assertRaises(ValueError):
                    audit.locked_packages(path)
