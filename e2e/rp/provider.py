"""Independent OIDC client: Authlib OAuth2Session and its OpenID validator.

Only HTTP metadata/JWKS/token/UserInfo are used. This module imports no OP code.
"""
from urllib.parse import urlsplit
import time

from authlib.integrations.base_client.sync_openid import OpenIDMixin
from authlib.integrations.requests_client import OAuth2Session
import requests
from joserfc import jwt
from joserfc.jwk import KeySet
from joserfc.errors import InvalidKeyIdError, MissingKeyError

from faults import WireFaults


class Provider(OpenIDMixin):
    def __init__(self, issuer, client, callback, certificate):
        self.issuer = issuer
        self.client = client
        self.client_id = client["client_id"]
        self.callback = callback
        self.certificate = certificate
        self.server_metadata = {}
        self.faults = WireFaults()
        self.http = requests.Session()
        self.http.trust_env = False
        self.http.verify = certificate
        self.http.mount("https://", self.faults)

    def load_server_metadata(self):
        if not self.server_metadata:
            response = self.http.get(self.issuer + "/.well-known/openid-configuration", timeout=5,
                                     allow_redirects=False)
            response.raise_for_status()
            data = response.json()
            if data.get("issuer") != self.issuer:
                raise ValueError("DiscoveryIssuerMismatch")
            origin = urlsplit(self.issuer)
            for field in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "end_session_endpoint"):
                value = urlsplit(data[field])
                if (value.scheme, value.netloc) != (origin.scheme, origin.netloc):
                    raise ValueError("UnexpectedProviderEndpoint")
            # The initial interoperability profile fixes RS256, independently of optional algorithms.
            data["id_token_signing_alg_values_supported"] = ["RS256"]
            self.server_metadata = data
        return self.server_metadata

    def fetch_jwk_set(self, force=False):
        metadata = self.load_server_metadata()
        if "jwks" not in metadata or force:
            response = self.http.get(metadata["jwks_uri"], timeout=5, allow_redirects=False)
            response.raise_for_status()
            metadata["jwks"] = response.json()
        return metadata["jwks"]

    def oauth(self, **kwargs):
        client = OAuth2Session(
            self.client_id, self.client["client_secret"] or None,
            token_endpoint_auth_method=self.client["method"], redirect_uri=self.callback,
            code_challenge_method="S256", default_timeout=5, **kwargs)
        client.trust_env = False
        client.verify = self.certificate
        client.mount("https://", self.faults)
        return client

    def validate_identity(self, token, nonce, previous=None):
        # Explicit audience constraint also covers a foreign aud with a plausible azp.
        identity = self.parse_id_token(token, nonce, leeway=0, claims_options={
            "iss": {"essential": True, "value": self.issuer},
            "aud": {"essential": True, "value": self.client_id},
        })
        if not identity or not isinstance(identity.get("sub"), str) or not identity["sub"]:
            raise ValueError("MissingSubject")
        if previous and (identity["sub"] != previous["sub"]
                         or identity.get("auth_time") != previous.get("auth_time")):
            raise ValueError("RefreshIdentityChanged")
        return identity

    def userinfo(self, oauth, identity):
        response = oauth.get(self.load_server_metadata()["userinfo_endpoint"], allow_redirects=False)
        response.raise_for_status()
        data = response.json()
        if data.get("sub") != identity["sub"]:
            raise ValueError("UserInfoSubjectMismatch")
        return data

    def configure_fault(self, mode):
        if mode not in WireFaults.MODES:
            raise ValueError("Unknown wire fault")
        if self.faults.mode != mode:
            self.server_metadata = {}
        self.faults.mode = mode

    def validate_logout(self, raw):
        """Separate JWT purpose and strict errata-set-1 claims; no OP implementation imports."""
        if not isinstance(raw, str) or len(raw) > 16384:
            raise ValueError("InvalidLogoutToken")
        try:
            token = jwt.decode(raw, KeySet.import_key_set(self.fetch_jwk_set()), algorithms=["RS256"])
        except (InvalidKeyIdError, MissingKeyError):
            token = jwt.decode(raw, KeySet.import_key_set(self.fetch_jwk_set(force=True)), algorithms=["RS256"])
        claims = token.claims
        jwt.JWTClaimsRegistry(iss={"essential": True, "value": self.issuer},
                              aud={"essential": True, "value": self.client_id},
                              iat={"essential": True}, exp={"essential": True},
                              jti={"essential": True}).validate(claims)
        if (token.header.get("typ") != "logout+jwt" or "nonce" in claims
                or type(claims["iat"]) is not int or type(claims["exp"]) is not int
                or claims["exp"] <= claims["iat"] or claims["iat"] < time.time() - 120
                or claims["exp"] - claims["iat"] > 120
                or not isinstance(claims["jti"], str) or not claims["jti"]):
            raise ValueError("InvalidLogoutClaims")
        if not any(isinstance(claims.get(c), str) and claims[c] for c in ("sid", "sub")):
            raise ValueError("MissingLogoutSession")
        for name in ("sid", "sub"):
            if name in claims and (not isinstance(claims[name], str) or not claims[name]):
                raise ValueError("InvalidLogoutSession")
        events = claims.get("events")
        if (not isinstance(events, dict)
                or not isinstance(events.get("http://schemas.openid.net/event/backchannel-logout"), dict)):
            raise ValueError("MissingLogoutEvent")
        return claims
