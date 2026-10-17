"""Audit exact, hashed RP test dependencies against OSV; unavailable is never passed."""
import argparse
import importlib.metadata
import json
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request


def locked_packages(path):
    packages = []
    current = None
    hashes = 0
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        value = line.strip().removesuffix("\\").strip()
        if not value or value.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)", value)
        if match:
            if current and hashes == 0:
                raise ValueError("Missing package hashes")
            current = {"name": match[1], "version": match[2]}
            packages.append(current)
            hashes = 0
        elif re.fullmatch(r"--hash=sha256:[a-f0-9]{64}", value) and current:
            hashes += 1
        else:
            raise ValueError("Dependencies must use exact versions and SHA-256 hashes")
    names = [re.sub(r"[-_.]+", "-", item["name"].lower()) for item in packages]
    if not packages or not hashes or len(names) != len(set(names)):
        raise ValueError("Empty or duplicate dependency lock")
    return packages


def audit(path):
    packages = locked_packages(path)
    for package in packages:
        if importlib.metadata.version(package["name"]) != package["version"]:
            raise ValueError("Installed RP dependency differs from the lock")
    payload = {"queries": [{"package": {"ecosystem": "PyPI", "name": item["name"]},
                            "version": item["version"]} for item in packages]}
    request = urllib.request.Request("https://api.osv.dev/v1/querybatch",
                                     data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        results = json.load(response)["results"]
    if len(results) != len(packages):
        raise ValueError("Incomplete advisory response")
    for package, result in zip(packages, results):
        package["advisories"] = [item["id"] for item in result.get("vulns", [])]
    return {"status": "failed" if any(p["advisories"] for p in packages) else "passed",
            "complete": True, "ecosystem": "PyPI", "scope": "locked RP test dependencies", "packages": packages}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lock", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = audit(args.lock)
    except (ValueError, KeyError, OSError, urllib.error.URLError, importlib.metadata.PackageNotFoundError) as error:
        result = {"status": "failed", "complete": False, "error_type": type(error).__name__}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
