import copy
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from provider import Provider
from joserfc import jwt
from joserfc.jwk import RSAKey


class IndependentProviderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = RSAKey.generate_key(parameters={"kid": "initial"})
        cls.next_key = RSAKey.generate_key(parameters={"kid": "rotated"})

    def setUp(self):
        self.provider = Provider("https://issuer.example.test", {
            "client_id": "independent-rp", "client_secret": "fixture-only", "method": "client_secret_basic"
        }, "https://rp.example.test/callback", "unused-fixture-certificate")
        self.provider.server_metadata = {"issuer": self.provider.issuer,
                                         "id_token_signing_alg_values_supported": ["RS256"]}
        self.provider.fetch_jwk_set = Mock(return_value={"keys": [self.key.as_dict()]})
        self.claims = {"iss": self.provider.issuer, "aud": ["independent-rp"], "sub": "subject",
                       "iat": int(time.time()) - 1, "exp": int(time.time()) + 120,
                       "auth_time": int(time.time()) - 5, "nonce": "expected-nonce"}

    def token(self, claims=None, key=None):
        key = key or self.key
        return {"id_token": jwt.encode({"alg": "RS256", "kid": key.as_dict()["kid"]},
                                        claims or self.claims, key), "access_token": "opaque-test-fixture"}

    def test_signed_identity_is_accepted_and_nonce_is_required(self):
        identity = self.provider.validate_identity(self.token(), "expected-nonce")
        self.assertEqual("subject", identity["sub"])
        with self.assertRaises(Exception):
            self.provider.validate_identity(self.token(), "different-nonce")

    def test_state_mismatch_is_rejected_before_a_token_http_request(self):
        with self.provider.oauth(state="expected-state") as oauth:
            with self.assertRaises(Exception) as caught:
                oauth.fetch_token("https://issuer.example.test/token",
                                  authorization_response="https://rp.example.test/callback?code=unused&state=wrong-state")
            self.assertEqual("MismatchingStateException", type(caught.exception).__name__)
            self.assertEqual(0, self.provider.faults.counts["token"])

    def test_wrong_audience_cannot_be_hidden_by_a_valid_azp(self):
        changed = dict(self.claims, aud=["another-client"], azp="independent-rp")
        with self.assertRaises(Exception):
            self.provider.validate_identity(self.token(changed), "expected-nonce")

    def test_wrong_issuer_expiry_and_signature_are_rejected(self):
        for claim, value in (("iss", "https://other.example.test"), ("exp", int(time.time()) - 1)):
            with self.subTest(claim=claim), self.assertRaises(Exception):
                self.provider.validate_identity(self.token(dict(self.claims, **{claim: value})), "expected-nonce")
        with self.assertRaises(Exception):
            self.provider.validate_identity(self.token(key=self.next_key), "expected-nonce")

    def test_refresh_preserves_subject_and_authentication_time(self):
        identity = self.provider.validate_identity(self.token(), "expected-nonce")
        for claim, value in (("sub", "different-subject"), ("auth_time", self.claims["auth_time"] + 1)):
            with self.subTest(claim=claim), self.assertRaises(ValueError):
                self.provider.validate_identity(self.token(dict(self.claims, **{claim: value})), None, identity)

    def test_unknown_kid_refetches_jwks_and_old_key_overlap_remains_valid(self):
        self.provider.fetch_jwk_set = Mock(side_effect=[
            {"keys": [self.key.as_dict()]}, {"keys": [self.key.as_dict(), self.next_key.as_dict()]}])
        self.assertEqual("subject", self.provider.validate_identity(self.token(key=self.next_key), "expected-nonce")["sub"])
        self.assertTrue(self.provider.fetch_jwk_set.call_args_list[-1].kwargs["force"])

    def test_userinfo_subject_must_match_the_validated_identity(self):
        self.provider.server_metadata["userinfo_endpoint"] = "https://issuer.example.test/userinfo"
        oauth = Mock()
        oauth.get.return_value.json.return_value = {"sub": "another-subject"}
        with self.assertRaises(ValueError):
            self.provider.userinfo(oauth, {"sub": "subject"})

    def test_discovery_issuer_is_checked_before_following_its_endpoints(self):
        self.provider.server_metadata = {}
        self.provider.http.get = Mock()
        self.provider.http.get.return_value.json.return_value = {"issuer": "https://other.example.test"}
        with self.assertRaises(ValueError):
            self.provider.load_server_metadata()

    def test_fault_configuration_rejects_unknown_modes_and_discards_cached_keys(self):
        self.provider.configure_fault("issuer")
        self.assertEqual({}, self.provider.server_metadata)
        with self.assertRaises(ValueError):
            self.provider.configure_fault("not-a-fault")


if __name__ == "__main__":
    unittest.main()
