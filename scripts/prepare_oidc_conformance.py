"""Prepare isolated OIDC fixtures; preparation never records a conformance pass.

Only Python's standard library and the JDK keytool are needed. Generated credentials
and private keys are confined to a new directory beneath this checkout's .tmp/.
No configuration is uploaded and no system certificate store is changed.
"""
import argparse
import base64
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config" / "oidc"


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def digest(path):
    # Git may check out CRLF on Windows; lock the normalized UTF-8 source.
    return hashlib.sha256(Path(path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def validate_catalogue(profile, lock):
    plans = {plan["name"]: plan for plan in profile["plans"]}
    if len(plans) != len(profile["plans"]) or set(plans) != {p["name"] for p in lock["plans"]}:
        raise ValueError("Profile and locked plan names do not match")
    classes = [module["class"] for plan in lock["plans"] for module in plan["modules"]]
    coverage = Counter(module for item in profile["requirements"] for module in item["modules"])
    if set(coverage) != set(classes) or any(count != 1 for count in coverage.values()):
        raise ValueError("Every locked module must have exactly one requirement classification")
    if len({item["id"] for item in profile["requirements"]}) != len(profile["requirements"]):
        raise ValueError("Duplicate requirement identifier")
    for plan in lock["plans"]:
        selected = plans[plan["name"]]
        if any(selected["variant"].get(k) != v for k, v in
               {"server_metadata": "discovery", "client_registration": "static_client"}.items()):
            raise ValueError("The prepared profile requires discovery and static clients")
        fixed = plan.get("plan_fixed_variant", {})
        supplied = selected["api_variant"]
        if set(fixed) & set(supplied) or dict(supplied, **fixed) != selected["variant"]:
            raise ValueError("API variants must omit parameters fixed by the official plan")
        if set(selected["module_overrides"]) - {m["class"] for m in plan["modules"]}:
            raise ValueError("Variant override references an unknown module")
        for module in plan["modules"]:
            configured = dict(selected["module_defaults"], **selected["module_overrides"].get(module["class"], {}))
            if configured != module["fixed_variant"]:
                raise ValueError("Configured variants differ from the official plan")
    return {"plans": len(plans), "modules": len(classes), "requirements": len(profile["requirements"])}


def verify_source(directory, lock):
    directory = Path(directory).resolve(strict=True)
    revision = subprocess.run(["git", "-C", str(directory), "rev-parse", "HEAD"],
                              check=True, capture_output=True, text=True).stdout.strip()
    if revision != lock["revision"]:
        raise ValueError("Suite checkout differs from the locked revision")
    for source in lock["source_files"]:
        name, expected = source["path"], source["sha256_lf"]
        path = (directory / name).resolve(strict=True)
        if not path.is_relative_to(directory) or digest(path) != expected:
            raise ValueError("Suite source hash differs from the lock: " + name)
    return {"revision": revision, "files_checked": len(lock["source_files"])}


def https_base(value, *, loopback=False, context=False):
    if not isinstance(value, str) or any(ord(char) < 33 for char in value) or "\\" in value:
        raise ValueError("Invalid HTTPS URL")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise ValueError("Invalid HTTPS URL") from None
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.password is not None or parts.query or parts.fragment or value.endswith("/")
            or (port is not None and not 1 <= port <= 65535)):
        raise ValueError("HTTPS URL must have a host, no userinfo/query/fragment or trailing slash")
    if loopback and parts.hostname != "127.0.0.1":
        raise ValueError("Lab issuer must use 127.0.0.1")
    if context and parts.path != "/auth-server":
        raise ValueError("Lab issuer must use the /auth-server context")
    if not context and parts.path:
        raise ValueError("Suite base URL must contain only scheme, host and port")
    return value


def render_template(template, values):
    if isinstance(template, dict):
        return {key: render_template(value, values) for key, value in template.items()}
    if isinstance(template, list):
        return [render_template(value, values) for value in template]
    if not isinstance(template, str):
        return template

    def replace(match):
        if match[1] not in values or not isinstance(values[match[1]], str) or not values[match[1]]:
            raise ValueError("Missing template value: " + match[1])
        return values[match[1]]

    return re.sub(r"\$\{([A-Z0-9_]+)\}", replace, template)


def private_directory(path, *, create=False):
    path = Path(path).resolve()
    private_root = (ROOT / ".tmp").resolve()
    if path == private_root or not path.is_relative_to(private_root):
        raise ValueError("Private lab files must be inside a child directory of this checkout's .tmp/")
    if create:
        path.mkdir(parents=True, exist_ok=False, mode=0o700)
    elif not path.is_dir():
        raise ValueError("Private lab directory does not exist")
    return path


def prepare(output, suite_base, *, port=None, alias=None, token_format="OPAQUE", keytool="keytool", interop=False):
    https_base(suite_base)
    if interop and (urlsplit(suite_base).hostname != "localhost" or not urlsplit(suite_base).port):
        raise ValueError("Interop RP requires a localhost HTTPS origin with an explicit port")
    if alias is None:
        alias = "construk-" + secrets.token_hex(8)
    if not re.fullmatch(r"[a-z][a-z0-9-]{2,39}", alias):
        raise ValueError("Alias must be 3-40 lowercase ASCII letters/digits/hyphens, starting with a letter")
    if token_format not in ("OPAQUE", "JWT"):
        raise ValueError("Access token format must be OPAQUE or JWT")
    if port is None:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid lab port")
    issuer = https_base(f"https://127.0.0.1:{port}/auth-server", loopback=True, context=True)
    keytool_path = shutil.which(keytool)
    if not keytool_path:
        raise ValueError("JDK keytool is required")
    profile, lock = read_json(CONFIG / "conformance-profile.json"), read_json(CONFIG / "conformance-suite.lock.json")
    validate_catalogue(profile, lock)
    output = private_directory(output, create=True)
    callback = suite_base + "/test/a/" + alias + "/callback"
    clients = []
    for suffix, method in (("basic", "client_secret_basic"), ("second", "client_secret_basic"),
                           ("post", "client_secret_post"), ("public", "none")):
        clients.append({"client_id": alias + "-" + suffix, "method": method,
                        "client_secret": secrets.token_urlsafe(48) if method != "none" else "",
                        "require_pkce": method == "none"})
    values = {"ALIAS": alias, "ISSUER": issuer, "CLIENT_ID": clients[0]["client_id"],
              "CLIENT_SECRET": clients[0]["client_secret"], "CLIENT2_ID": clients[1]["client_id"],
              "CLIENT2_SECRET": clients[1]["client_secret"], "POST_CLIENT_ID": clients[2]["client_id"],
              "POST_CLIENT_SECRET": clients[2]["client_secret"]}
    suite_config = render_template(read_json(CONFIG / "suite-config.template.json"), values)
    write_json(output / "suite-config.private.json", suite_config)
    lab = {"schema_version": 1, "issuer": issuer, "suite_base_url": suite_base, "alias": alias,
           "callback": callback, "port": port, "access_token_format": token_format, "clients": clients,
           "username": alias + "-user", "password": secrets.token_urlsafe(32),
           "database_password": secrets.token_urlsafe(32), "pepper": secrets.token_urlsafe(48),
           "key_encryption_key": base64.b64encode(secrets.token_bytes(32)).decode(),
           "keystore_password": secrets.token_urlsafe(32)}
    if interop:
        lab["interop"] = {"post_logout_redirect_uri": suite_base + "/signed-out",
                          "outsider_username": alias + "-outsider",
                          "outsider_password": secrets.token_urlsafe(32)}
    write_json(output / "lab.private.json", lab)
    if interop:
        # RP registration and TLS only: no OP users, pepper, KEK or database settings.
        write_json(output / "rp.private.json", {
            "issuer": issuer, "suite_base_url": suite_base, "callback": callback,
            "clients": clients, "keystore_password": lab["keystore_password"],
            "interop": {"post_logout_redirect_uri": lab["interop"]["post_logout_redirect_uri"]},
        })
    env = dict(os.environ, OIDC_LAB_STORE_PASSWORD=lab["keystore_password"])
    args = [keytool_path, "-genkeypair", "-alias", "oidc-lab", "-keyalg", "RSA", "-keysize", "2048",
            "-storetype", "PKCS12", "-keystore", str(output / "server.p12"),
            "-storepass:env", "OIDC_LAB_STORE_PASSWORD", "-dname", "CN=OIDC isolated lab",
            "-validity", "2", "-ext", "SAN=IP:127.0.0.1,DNS:localhost", "-noprompt"]
    subprocess.run(args, env=env, check=True, capture_output=True)
    subprocess.run([keytool_path, "-exportcert", "-rfc", "-alias", "oidc-lab", "-keystore",
                    str(output / "server.p12"), "-storepass:env", "OIDC_LAB_STORE_PASSWORD",
                    "-file", str(output / "server.crt")], env=env, check=True, capture_output=True)
    for plan in profile["plans"]:
        write_json(output / (plan["name"] + ".request.private.json"),
                   {"planName": plan["name"], "variant": plan["api_variant"], "configuration": suite_config})
    report = {"status": "prepared", "official_suite": "not_run", "certification": "not_requested",
              "revision": lock["revision"], "issuer": issuer, "suite_base_url": suite_base,
              "callback": callback, "alias": alias, "access_token_format": token_format,
              "client_count": len(clients), "database": "ephemeral H2", "mail": "mocked",
              "plans": [{"name": p["name"], "variant": p["variant"], "status": "not_run"}
                        for p in profile["plans"]]}
    write_json(output / "preparation.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="Validate catalogue and optionally pinned upstream sources")
    check.add_argument("--source-directory", type=Path)
    create = commands.add_parser("prepare", help="Create fresh private lab inputs and TLS certificate")
    create.add_argument("--output-directory", type=Path, required=True)
    create.add_argument("--suite-base-url", default="https://localhost:8443")
    create.add_argument("--port", type=int)
    create.add_argument("--alias")
    create.add_argument("--access-token-format", choices=("OPAQUE", "JWT"), default="OPAQUE")
    create.add_argument("--interop", action="store_true", help="Add independent RP/logout/role fixtures")
    args = parser.parse_args()
    try:
        if args.command == "check":
            profile, lock = read_json(CONFIG / "conformance-profile.json"), read_json(CONFIG / "conformance-suite.lock.json")
            result = validate_catalogue(profile, lock)
            if args.source_directory:
                result["source"] = verify_source(args.source_directory, lock)
            result["official_suite"] = "not_run"
        else:
            result = prepare(args.output_directory, args.suite_base_url, port=args.port,
                             alias=args.alias, token_format=args.access_token_format, interop=args.interop)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError, KeyError) as error:
        # Native command lines or HTTP bodies can contain secrets. Do not echo them.
        message = str(error) if isinstance(error, (ValueError, KeyError)) else type(error).__name__
        print("Conformance preparation failed: " + message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
