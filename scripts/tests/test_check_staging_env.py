import base64
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_staging_env as checker  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DIGEST = "a" * 64


def valid():
    return {
        "STAGING_DOMAIN": "staging.construk.es",
        "AUTH_SERVER_IMAGE": "ghcr.io/construk/auth-server@sha256:" + DIGEST,
        "PORTAL_ADMIN_IMAGE": "ghcr.io/construk/portal-admin@sha256:" + DIGEST,
        "AUTH_DB_USERNAME": "auth_server",
        "AUTH_DB_PASSWORD": "p" * 32,
        "AUTH_KEY_ENCRYPTION_KEY": base64.b64encode(bytes(range(32))).decode(),
        "AUTH_AUDIT_PEPPER": "q" * 40,
        "OIDC_ISSUER": "https://staging.construk.es/auth-server",
        "OIDC_ALLOWED_ORIGINS": "https://staging.construk.es",
        "BFF_PORTAL_ADMIN_CLIENT_SECRET": "s" * 32,
        "BFF_PORTAL_ADMIN_ORIGIN": "https://staging.construk.es",
        "SMTP_HOST": "smtp.construk.es",
        "SMTP_USERNAME": "mailer",
        "SMTP_PASSWORD": "m" * 20,
        "SMTP_FROM": "no-reply@construk.es",
    }


class CheckStagingEnvTest(unittest.TestCase):
    def test_valid_environment_passes(self):
        self.assertEqual([], checker.problems(valid()))

    def test_example_file_is_rejected_as_placeholders(self):
        values = checker.parse((ROOT / "deploy/staging/staging.env.example").read_text(encoding="utf-8"))
        self.assertTrue(checker.problems(values))

    def test_missing_values_are_named_without_their_content(self):
        values = valid()
        del values["AUTH_DB_PASSWORD"]
        self.assertEqual(["AUTH_DB_PASSWORD is missing or empty"], checker.problems(values))

    def test_images_must_be_pinned_by_digest(self):
        values = valid() | {"AUTH_SERVER_IMAGE": "ghcr.io/construk/auth-server:latest"}
        self.assertIn("AUTH_SERVER_IMAGE must be ghcr.io/construk/auth-server@sha256:<digest>", checker.problems(values))

    def test_local_images_need_the_flag_and_a_commit_tag(self):
        local = valid() | {"AUTH_SERVER_IMAGE": "auth-staging/auth-server:74b3089"}
        self.assertTrue(checker.problems(local))
        self.assertEqual([], checker.problems(local, local_images=True))
        untagged = valid() | {"AUTH_SERVER_IMAGE": "auth-staging/auth-server:latest"}
        self.assertTrue(checker.problems(untagged, local_images=True))

    def test_issuer_must_be_https_on_the_staging_domain(self):
        for issuer in ("http://staging.construk.es/auth-server", "https://other.construk.es/auth-server",
                       "https://staging.construk.es/auth"):
            with self.subTest(issuer=issuer):
                self.assertIn("OIDC_ISSUER must be https://staging.construk.es/auth-server",
                              checker.problems(valid() | {"OIDC_ISSUER": issuer}))

    def test_wildcard_or_plain_http_origins_are_rejected(self):
        values = valid() | {"OIDC_ALLOWED_ORIGINS": "https://staging.construk.es,*"}
        self.assertIn("OIDC_ALLOWED_ORIGINS accepts exact https origins only", checker.problems(values))

    def test_weak_secrets_are_rejected(self):
        values = valid() | {"AUTH_KEY_ENCRYPTION_KEY": base64.b64encode(b"short").decode(), "AUTH_AUDIT_PEPPER": "x"}
        found = checker.problems(values)
        self.assertIn("AUTH_KEY_ENCRYPTION_KEY must be 32 random bytes in Base64", found)
        self.assertIn("AUTH_AUDIT_PEPPER must have at least 32 characters", found)

    def test_malformed_lines_are_rejected(self):
        with self.assertRaises(ValueError):
            checker.parse("not a variable\n")


if __name__ == "__main__":
    unittest.main()
