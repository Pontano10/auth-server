#!/usr/bin/env python3
"""Validates a staging environment file before the stack starts (OPS-01).

Fails on missing or placeholder values, images not pinned by digest, an issuer that is not
HTTPS on the staging domain, and secrets weaker than OPERATIONS.md requires. Prints only
variable names, never values.
"""
import argparse
import base64
import binascii
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

REQUIRED = (
    "STAGING_DOMAIN", "AUTH_SERVER_IMAGE", "PORTAL_ADMIN_IMAGE", "AUTH_DB_USERNAME",
    "AUTH_DB_PASSWORD", "AUTH_KEY_ENCRYPTION_KEY", "AUTH_AUDIT_PEPPER", "OIDC_ISSUER",
    "OIDC_ALLOWED_ORIGINS", "BFF_PORTAL_ADMIN_CLIENT_SECRET", "BFF_PORTAL_ADMIN_ORIGIN",
    "SMTP_HOST", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM",
)
IMAGES = {"AUTH_SERVER_IMAGE": "ghcr.io/construk/auth-server", "PORTAL_ADMIN_IMAGE": "ghcr.io/construk/portal-admin"}
PLACEHOLDER = re.compile(r"<[^>]*>|example\.(org|com)|changeme", re.IGNORECASE)


def parse(text):
    values = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
            raise ValueError(f"line {number} is not NAME=value")
        values[name] = value
    return values


def problems(values, local_images=False):
    found = []
    for name in REQUIRED:
        value = values.get(name, "")
        if not value:
            found.append(f"{name} is missing or empty")
        elif PLACEHOLDER.search(value):
            found.append(f"{name} still holds a placeholder")
    if found:
        return found
    for name, repository in IMAGES.items():
        # --local-images: built on the host from a known commit (no registry access).
        local = "auth-staging/" + repository.rsplit("/", 1)[1]
        if local_images and re.fullmatch(re.escape(local) + r":[0-9a-f]{7,40}", values[name]):
            continue
        if not re.fullmatch(re.escape(repository) + r"@sha256:[0-9a-f]{64}", values[name]):
            found.append(f"{name} must be {repository}@sha256:<digest>")
    domain = values["STAGING_DOMAIN"]
    origin = f"https://{domain}"
    issuer = urlsplit(values["OIDC_ISSUER"])
    if issuer.scheme != "https" or issuer.netloc != domain or issuer.path != "/auth-server" or issuer.query or issuer.fragment:
        found.append(f"OIDC_ISSUER must be {origin}/auth-server")
    if origin not in [o.strip() for o in values["OIDC_ALLOWED_ORIGINS"].split(",")]:
        found.append(f"OIDC_ALLOWED_ORIGINS must include {origin}")
    if any(o.strip() == "*" or not o.strip().startswith("https://") for o in values["OIDC_ALLOWED_ORIGINS"].split(",")):
        found.append("OIDC_ALLOWED_ORIGINS accepts exact https origins only")
    if values["BFF_PORTAL_ADMIN_ORIGIN"] != origin:
        found.append(f"BFF_PORTAL_ADMIN_ORIGIN must be {origin}")
    try:
        key = base64.b64decode(values["AUTH_KEY_ENCRYPTION_KEY"], validate=True)
    except (binascii.Error, ValueError):
        key = b""
    if len(key) != 32:
        found.append("AUTH_KEY_ENCRYPTION_KEY must be 32 random bytes in Base64")
    if len(values["AUTH_AUDIT_PEPPER"]) < 32:
        found.append("AUTH_AUDIT_PEPPER must have at least 32 characters")
    if values["AUTH_AUDIT_PEPPER"] == values["AUTH_KEY_ENCRYPTION_KEY"]:
        found.append("AUTH_AUDIT_PEPPER must be independent of AUTH_KEY_ENCRYPTION_KEY")
    for name in ("AUTH_DB_PASSWORD", "BFF_PORTAL_ADMIN_CLIENT_SECRET"):
        if len(values[name]) < 24:
            found.append(f"{name} must have at least 24 characters")
    if values.get("OIDC_ACCESS_TOKEN_FORMAT", "OPAQUE") not in ("OPAQUE", "JWT"):
        found.append("OIDC_ACCESS_TOKEN_FORMAT must be OPAQUE or JWT")
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("env_file", type=Path)
    parser.add_argument("--local-images", action="store_true", help="accept auth-staging/<name>:<commit> built on the host")
    args = parser.parse_args(argv)
    path = args.env_file
    try:
        found = problems(parse(path.read_text(encoding="utf-8")), args.local_images)
    except (OSError, ValueError) as error:
        found = [f"{path}: {error}"]
    for problem in found:
        print("staging env: " + problem, file=sys.stderr)
    if not found:
        print(f"staging env: {path} is valid")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
