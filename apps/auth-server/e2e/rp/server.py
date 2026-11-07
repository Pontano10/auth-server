"""Test-only HTTPS server RP. Tokens remain in process memory, outside the browser.

Parent-only stdin/stdout IPC configures adversarial wire faults and observes test
credentials. These controls do not exist on HTTP and are not product features.
"""
import base64
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
import sys
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization.pkcs12 import load_key_and_certificates
import requests

from provider import Provider

directory = Path(sys.argv[1]).resolve()
lab = json.loads((directory / "rp.private.json").read_text(encoding="utf-8"))
origin = lab["suite_base_url"]
rp_url = urlsplit(origin)
if rp_url.scheme != "https" or rp_url.hostname != "localhost" or not lab.get("interop"):
    raise ValueError("Independent RP requires its own prepared HTTPS lab")
providers = [Provider(lab["issuer"], client, lab["callback"], str(directory / "server.crt"))
             for client in lab["clients"]]
sessions = {}
resource_origin = None
lock = threading.RLock()
logout_seen = {}
logout_observations = {"received": 0, "duplicates": 0, "terminated": 0, "unavailable": 0, "rejected": 0}
logout_rejections = []  # Exception class names only, for diagnostics.
logout_tokens = []  # Parent IPC only, never returned on HTTP or recorded in public reports.
logout_unavailable = 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Request URLs can contain authorization codes or ID-token hints.

    def respond(self, status, data, *, location=None, cookie=None, html=False):
        body = data.encode() if html else json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8" if html else "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def current(self):
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        sid = cookie.get("RP_SESSION")
        return (sid.value, sessions.get(sid.value)) if sid else (None, None)

    def do_GET(self):
        with lock:
            try:
                self.get_route()
            except requests.RequestException:
                self.respond(503, {"error": "provider_unavailable"})
            except Exception as error:
                self.respond(400, {"error": "invalid_oidc_response", "error_type": type(error).__name__})

    def get_route(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if any(len(value) != 1 for value in query.values()):
            raise ValueError("AmbiguousCallback")
        sid, session = self.current()
        if url.path == "/health":
            return self.respond(200, {"processId": os.getpid(), "validator": "Authlib@1.9.1/joserfc@1.8.0"})
        if url.path == "/login":
            provider = providers[int(query.get("client", ["0"])[0])]
            oauth = provider.oauth(scope="openid" if "minimal" in query else "openid profile email offline_access")
            nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
            target, state = oauth.create_authorization_url(provider.load_server_metadata()["authorization_endpoint"],
                                                          nonce=nonce, code_verifier=verifier)
            oauth.state = state
            sid = secrets.token_urlsafe(32)
            sessions[sid] = dict(oauth=oauth, provider=provider, state=state, nonce=nonce,
                                 verifier=verifier, csrf=secrets.token_urlsafe(32), authenticated=False)
            return self.respond(302, {}, location=target,
                                cookie="RP_SESSION=" + sid + "; Secure; HttpOnly; SameSite=Lax; Path=/")
        if url.path == urlsplit(lab["callback"]).path:
            if not session or session.get("consumed"):
                raise ValueError("MissingOrConsumedTransaction")
            session["consumed"] = True
            try:
                token = session["oauth"].fetch_token(
                    session["provider"].load_server_metadata()["token_endpoint"],
                    authorization_response=origin + self.path, code_verifier=session["verifier"],
                    allow_redirects=False)
                identity = session["provider"].validate_identity(token, session["nonce"])
                user = session["provider"].userinfo(session["oauth"], identity)
                session.update(tokens=token, identity=dict(identity), user=user, authenticated=True)
            except Exception:
                session["oauth"].token = None
                session.pop("tokens", None)
                session["authenticated"] = False
                raise
            return self.respond(302, {}, location=origin + "/")
        if url.path == "/me":
            return self.respond(200, {"authenticated": bool(session and session["authenticated"]),
                                      **({"sub": session["identity"]["sub"], "csrf": session["csrf"]}
                                         if session and session["authenticated"] else {})})
        if url.path == "/begin-logout":
            if not session or not session["authenticated"]:
                return self.respond(401, {})
            values = session["provider"].create_logout_url(
                post_logout_redirect_uri=lab["interop"]["post_logout_redirect_uri"],
                id_token_hint=session["tokens"]["id_token"], client_id=session["provider"].client_id)
            session["logout_state"] = values["state"]
            return self.respond(302, {}, location=values["url"])
        if url.path == "/signed-out":
            if (not session or not session.get("logout_state")
                    or not secrets.compare_digest(query.get("state", [""])[0], session["logout_state"])):
                raise ValueError("InvalidLogoutState")
            session["oauth"].close()
            sessions.pop(sid, None)
            return self.respond(200, "<!doctype html><h1>Signed out</h1>", html=True,
                                cookie="RP_SESSION=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
        if url.path == "/":
            return self.respond(200, "<!doctype html><h1>Independent Authlib RP</h1>", html=True)
        self.respond(404, {})

    def do_POST(self):
        global logout_unavailable
        with lock:
            if urlsplit(self.path).path.startswith("/backchannel-logout/"):
                try:
                    if logout_unavailable > 0:
                        logout_unavailable -= 1
                        logout_observations["unavailable"] += 1
                        return self.respond(503, {"error": "temporarily_unavailable"})
                    client_id = urlsplit(self.path).path.rsplit("/", 1)[1]
                    index = next(i for i, p in enumerate(providers) if p.client_id == client_id)
                    length = int(self.headers.get("Content-Length", "0"))
                    if (length <= 0 or length > 16384
                            or self.headers.get("Content-Type", "").split(";")[0] != "application/x-www-form-urlencoded"):
                        raise ValueError("InvalidLogoutRequest")
                    values = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
                    if len(values.get("logout_token", [])) != 1:
                        raise ValueError("InvalidLogoutRequest")
                    raw = values["logout_token"][0]
                    claims = providers[index].validate_logout(raw)
                    logout_observations["received"] += 1
                    key = (claims["iss"], claims["jti"])
                    for old, expiry in list(logout_seen.items()):
                        if expiry < time.time():
                            logout_seen.pop(old, None)
                    if key in logout_seen:
                        logout_observations["duplicates"] += 1
                        return self.respond(200, {})
                    for session in sessions.values():
                        identity = session.get("identity", {})
                        if (session.get("authenticated") and session["provider"] is providers[index]
                                and ("sid" not in claims or claims["sid"] == identity.get("sid"))
                                and ("sub" not in claims or claims["sub"] == identity.get("sub"))):
                            session["oauth"].token = None
                            session.pop("tokens", None)
                            session["authenticated"] = False
                            logout_observations["terminated"] += 1
                    logout_seen[key] = claims["exp"]
                    logout_tokens.append(raw)
                    return self.respond(200, {})
                except Exception as error:
                    logout_observations["rejected"] += 1
                    logout_rejections.append(type(error).__name__ + ":" + str(error)[:80])
                    return self.respond(400, {"error": "invalid_request", "error_type": type(error).__name__})
            sid, session = self.current()
            if not session or not session["authenticated"]:
                return self.respond(401, {})
            if (self.headers.get("Origin") != origin
                    or not secrets.compare_digest(self.headers.get("X-RP-CSRF", ""), session["csrf"])):
                return self.respond(403, {})
            provider = session["provider"]
            try:
                if self.path == "/refresh":
                    original = session["identity"]
                    token = session["oauth"].refresh_token(provider.load_server_metadata()["token_endpoint"],
                                                          refresh_token=session["tokens"]["refresh_token"],
                                                          allow_redirects=False)
                    identity = provider.validate_identity(token, None, original)
                    user = provider.userinfo(session["oauth"], identity)
                    session.update(tokens=token, identity=dict(identity), user=user)
                    return self.respond(200, {"sub": identity["sub"]})
                if self.path in ("/api/online", "/api/local") and resource_origin:
                    response = requests.get(resource_origin + self.path.removeprefix("/api"),
                                            headers={"Authorization": "Bearer " + session["tokens"]["access_token"]},
                                            timeout=5, allow_redirects=False)
                    return self.respond(response.status_code, response.json())
                return self.respond(404, {})
            except requests.RequestException:
                return self.respond(503, {"error": "provider_unavailable"})
            except Exception as error:
                session["authenticated"] = False
                session.pop("tokens", None)
                session["oauth"].token = None
                return self.respond(400, {"error": "invalid_oidc_response", "error_type": type(error).__name__})


def control(server):
    global resource_origin, logout_unavailable
    for line in sys.stdin:
        command = json.loads(line)
        with lock:
            try:
                operation = command["operation"]
                if operation == "fault":
                    for provider in providers:
                        provider.configure_fault(command["mode"])
                    result = {"configured": True}
                elif operation == "tokens":
                    result = sessions[command["session"]]["tokens"]
                elif operation == "stats":
                    result = {"processId": os.getpid(), "counts": [p.faults.counts for p in providers],
                              "backchannel": dict(logout_observations), "rejections": list(logout_rejections[-3:])}
                elif operation == "logout_tokens":
                    result = list(logout_tokens)
                elif operation == "logout_unavailable":
                    count = command["count"]
                    if type(count) is not int or count < 0 or count > 5:
                        raise ValueError("InvalidOutageFixture")
                    logout_unavailable = count
                    result = {"configured": True}
                elif operation == "resource":
                    value = urlsplit(command["origin"])
                    if value.scheme != "http" or value.hostname != "127.0.0.1":
                        raise ValueError("Resource must be the local fixture")
                    resource_origin = command["origin"]
                    result = {"configured": True}
                elif operation == "validate":
                    identity = providers[0].validate_identity(command["token"], command.get("nonce"))
                    result = {"sub": identity["sub"]}
                elif operation == "refresh_keys":
                    jwks = providers[0].fetch_jwk_set(force=True)
                    result = {"refetched": True, "kids": sorted(
                        key["kid"] for key in jwks.get("keys", [])
                        if isinstance(key.get("kid"), str))}
                else:
                    raise ValueError("Unknown parent operation")
                print(json.dumps({"id": command["id"], "result": result}), flush=True)
            except Exception as error:
                print(json.dumps({"id": command["id"], "error": type(error).__name__}), flush=True)


key, certificate, _ = load_key_and_certificates((directory / "server.p12").read_bytes(),
                                               lab["keystore_password"].encode())
key_path = directory / "rp-tls.private.pem"
key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(str(directory / "server.crt"), str(key_path))
server = ThreadingHTTPServer(("127.0.0.1", rp_url.port), Handler)
server.socket = tls.wrap_socket(server.socket, server_side=True)
threading.Thread(target=control, args=(server,), daemon=True).start()
print(json.dumps({"ready": True, "processId": os.getpid(), "origin": origin}), flush=True)
try:
    server.serve_forever()
finally:
    server.server_close()
