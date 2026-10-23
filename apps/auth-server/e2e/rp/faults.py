"""Test-only wire faults, applied after real HTTPS responses, before library validation.

The forged signing key belongs to this fixture, never to auth-server. Replacing the
corresponding JWKS response lets individual claim checks be tested with valid
signatures. None of these faults is reachable through an HTTP control endpoint.
"""
import base64
import json
import time

from joserfc import jwt
from joserfc.jwk import RSAKey
from requests.adapters import HTTPAdapter
from requests.exceptions import ConnectionError


class WireFaults(HTTPAdapter):
    MODES = {"none", "network", "issuer", "audience", "nonce", "expired", "signature",
             "subject", "userinfo_subject", "refresh_subject", "discovery_issuer"}

    def __init__(self):
        super().__init__()
        self.mode = "none"
        self.counts = {"token": 0, "userinfo": 0, "jwks": 0, "discovery": 0}
        self.key = RSAKey.generate_key(parameters={"kid": "wire-fault-only"})

    def send(self, request, **kwargs):
        if self.mode == "network":
            raise ConnectionError("Simulated RP transport outage")
        response = super().send(request, **kwargs)
        endpoint = request.url.split("?", 1)[0].rsplit("/", 1)[-1]
        name = "discovery" if endpoint == "openid-configuration" else endpoint
        if name in self.counts:
            self.counts[name] += 1
        if response.status_code != 200:
            return response
        data = response.json()
        signed_fault = self.mode in {"issuer", "audience", "nonce", "expired", "subject", "refresh_subject"}
        if endpoint == "jwks" and signed_fault:
            data = {"keys": [self.key.as_dict()]}
        elif endpoint == "token" and "id_token" in data and self.mode == "signature":
            parts = data["id_token"].split(".")
            parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
            data["id_token"] = ".".join(parts)
        elif endpoint == "token" and "id_token" in data and signed_fault:
            payload = data["id_token"].split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            if self.mode == "issuer":
                claims["iss"] = "https://untrusted.example.test"
            elif self.mode == "audience":
                # An otherwise plausible azp must not bypass audience validation.
                claims["azp"] = claims["aud"][0] if isinstance(claims["aud"], list) else claims["aud"]
                claims["aud"] = ["another-client"]
            elif self.mode == "nonce":
                claims["nonce"] = "wrong-nonce"
            elif self.mode == "expired":
                claims["exp"] = int(time.time()) - 1
                claims["iat"] = int(time.time()) - 60
            else:
                claims["sub"] = "different-subject"
            data["id_token"] = jwt.encode({"alg": "RS256", "kid": "wire-fault-only"}, claims, self.key)
        elif endpoint == "userinfo" and self.mode == "userinfo_subject":
            data["sub"] = "different-userinfo-subject"
        elif name == "discovery" and self.mode == "discovery_issuer":
            data["issuer"] = "https://untrusted.example.test"
        response._content = json.dumps(data).encode()
        response.headers["Content-Length"] = str(len(response._content))
        return response
