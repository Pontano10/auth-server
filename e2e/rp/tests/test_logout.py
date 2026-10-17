import sys
from pathlib import Path
import time
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from provider import Provider
from joserfc import jwt
from joserfc.jwk import RSAKey


class IndependentLogoutTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = RSAKey.generate_key(parameters={"kid": "logout-key"})
        cls.foreign = RSAKey.generate_key(parameters={"kid": "foreign"})

    def setUp(self):
        self.provider = Provider("https://issuer.example", {"client_id": "rp", "client_secret": "fixture",
                                 "method": "client_secret_basic"}, "https://rp.example/cb", "fixture")
        self.provider.fetch_jwk_set = Mock(return_value={"keys": [self.key.as_dict(private=False)]})
        self.claims = dict(iss="https://issuer.example", aud=["rp"], iat=int(time.time())-1,
                           exp=int(time.time())+119, jti="event-1", sub="user", sid="session-1",
                           events={"http://schemas.openid.net/event/backchannel-logout": {}})

    def encoded(self, claims=None, key=None, header=None):
        key = key or self.key
        return jwt.encode(header or {"alg": "RS256", "kid": key.as_dict()["kid"], "typ": "logout+jwt"},
                          claims if claims is not None else self.claims, key)

    def test_accepts_signed_sid_sub_and_both(self):
        for omit in (None, "sid", "sub"):
            claims = dict(self.claims)
            if omit:
                claims.pop(omit)
            self.assertEqual("event-1", self.provider.validate_logout(self.encoded(claims))["jti"])

    def test_missing_required_claims_are_rejected(self):
        for field in ("iss", "aud", "iat", "exp", "jti", "events"):
            claims = dict(self.claims)
            claims.pop(field)
            with self.subTest(field=field), self.assertRaises(Exception):
                self.provider.validate_logout(self.encoded(claims))

    def test_wrong_issuer_audience_times_types_and_nonce_are_rejected(self):
        for field, value in (("iss", "https://foreign.example"), ("aud", ["foreign"]),
                             ("exp", int(time.time())-1), ("iat", int(time.time())+60),
                             ("iat", "yesterday"), ("exp", True), ("exp", int(time.time())+3600),
                             ("jti", 123), ("jti", ""), ("nonce", "forbidden"),
                             ("events", []), ("events", {}),
                             ("events", {"http://schemas.openid.net/event/backchannel-logout": []}),
                             ("sub", None), ("sid", [])):
            with self.subTest(field=field, value=value), self.assertRaises(Exception):
                self.provider.validate_logout(self.encoded(dict(self.claims, **{field: value})))
        claims = dict(self.claims)
        claims.pop("sub")
        claims.pop("sid")
        with self.assertRaises(Exception):
            self.provider.validate_logout(self.encoded(claims))

    def test_id_access_token_types_bad_signature_and_algorithm_are_rejected(self):
        for typ in ("JWT", "at+jwt", ""):
            with self.subTest(typ=typ), self.assertRaises(Exception):
                self.provider.validate_logout(self.encoded(header={"alg": "RS256", "kid": "logout-key", "typ": typ}))
        with self.assertRaises(Exception):
            self.provider.validate_logout(self.encoded(key=self.foreign))
        with self.assertRaises(Exception):
            self.provider.validate_logout(self.encoded(header={"alg": "RS384", "kid": "logout-key", "typ": "logout+jwt"}))
        for raw in (None, "not-a-jwt", "x" * 16385):
            with self.assertRaises(Exception):
                self.provider.validate_logout(raw)

    def test_unknown_kid_refetches_and_ignored_extensions_do_not_break_validation(self):
        self.provider.fetch_jwk_set = Mock(side_effect=[{"keys": [self.foreign.as_dict()]},
                                                       {"keys": [self.key.as_dict()]}])
        self.assertEqual("event-1", self.provider.validate_logout(self.encoded(dict(self.claims, extension=True)))["jti"])
        self.assertTrue(self.provider.fetch_jwk_set.call_args_list[-1].kwargs["force"])


if __name__ == "__main__":
    unittest.main()
