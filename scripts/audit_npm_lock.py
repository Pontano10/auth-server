"""Audit every exact package version in an npm package-lock.json against OSV.

The complete lockfile is scanned, including development and optional dependencies.
Findings covered by a current entry of config/security/advisory-exceptions.json (same advisory,
listed package, version not above maxVersion, not expired) are reported as accepted, not as
findings. Exit 1 for remaining advisory matches, 2 if the scan is incomplete.
"""
import argparse
import datetime
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path


OSV_QUERY_BATCH = "https://api.osv.dev/v1/querybatch"
EXCEPTIONS = Path("config/security/advisory-exceptions.json")


def _version_tuple(version):
    core = version.split("-", 1)[0].split("+", 1)[0]
    return tuple(int(part) if part.isdigit() else 0 for part in core.split("."))


def load_exceptions(path=EXCEPTIONS, today=None):
    """Current npm exceptions; expired or malformed entries are ignored (so they fail again)."""
    today = today or datetime.date.today()
    if not Path(path).exists():
        return []
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    current = []
    for entry in data.get("exceptions", []):
        try:
            if entry.get("ecosystem") != "npm":
                continue
            if datetime.date.fromisoformat(entry["expires"]) < today:
                continue
            if not entry["id"] or not entry["packages"] or not entry["maxVersion"]:
                continue
            current.append(entry)
        except (KeyError, TypeError, ValueError):
            continue
    return current


def accepted_by(finding, exceptions, aliases=()):
    ids = {finding["id"], *aliases}
    for entry in exceptions:
        if (entry["id"] in ids
                and finding["package"] in entry["packages"]
                and _version_tuple(finding["version"]) <= _version_tuple(entry["maxVersion"])):
            return entry
    return None


def locked_packages(path):
    lock = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(lock, dict) or int(lock.get("lockfileVersion", 0)) < 2:
        raise ValueError("npm lockfile version 2 or newer is required")
    entries = lock.get("packages")
    if not isinstance(entries, dict):
        raise ValueError("npm lockfile has no packages inventory")

    packages = set()
    for location, metadata in entries.items():
        if not location or not isinstance(metadata, dict) or metadata.get("link") is True:
            continue
        version = metadata.get("version")
        if not isinstance(version, str) or not version:
            raise ValueError(f"Missing resolved npm version for {location}")
        name = metadata.get("name")
        if not isinstance(name, str) or not name:
            name = _name_from_location(location)
        if not name:
            raise ValueError(f"Could not determine npm package name for {location}")
        packages.add((name, version))
    if not packages:
        raise ValueError("Empty npm package inventory; scan would be incomplete")
    return sorted(packages)


def _name_from_location(location):
    parts = location.split("/")
    indexes = [index for index, part in enumerate(parts) if part == "node_modules"]
    if not indexes:
        return None
    index = indexes[-1] + 1
    if index >= len(parts):
        return None
    name = parts[index]
    if name.startswith("@"):
        if index + 1 >= len(parts):
            return None
        name += "/" + parts[index + 1]
    return name


def audit(path, exceptions=None):
    exceptions = load_exceptions() if exceptions is None else exceptions
    packages = locked_packages(path)
    findings = []
    accepted = []
    for offset in range(0, len(packages), 100):
        batch = packages[offset:offset + 100]
        payload = {"queries": [
            {"package": {"ecosystem": "npm", "name": name}, "version": version}
            for name, version in batch
        ]}
        request = urllib.request.Request(
            OSV_QUERY_BATCH,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=45) as response:
            body = json.load(response)
        if not isinstance(body, dict):
            raise ValueError("OSV returned an invalid npm response")
        results = body.get("results")
        if not isinstance(results, list) or len(results) != len(batch):
            raise ValueError("OSV returned an incomplete npm batch")
        for (name, version), result in zip(batch, results):
            if not isinstance(result, dict):
                raise ValueError("OSV returned an invalid npm result")
            for vulnerability in result.get("vulns", []):
                if not isinstance(vulnerability, dict):
                    raise ValueError("OSV returned an invalid advisory")
                identifier = vulnerability["id"]
                finding = {
                    "package": name,
                    "version": version,
                    "id": identifier,
                    "url": "https://osv.dev/vulnerability/" + identifier,
                }
                entry = accepted_by(finding, exceptions, vulnerability.get("aliases") or ())
                if entry:
                    accepted.append({**finding, "expires": entry["expires"], "decision": entry.get("decision")})
                else:
                    findings.append(finding)
    return {
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "source": OSV_QUERY_BATCH,
        "ecosystem": "npm",
        "complete": True,
        "packages_checked": len(packages),
        "findings": findings,
        "accepted": accepted,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lock", type=Path)
    parser.add_argument("--output", type=Path, default=Path("apps/auth-server/target/security/osv-npm.json"))
    args = parser.parse_args()
    try:
        report = audit(args.lock)
    except (OSError, ValueError, KeyError, TypeError, urllib.error.URLError) as error:
        report = {
            "scanned_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "source": OSV_QUERY_BATCH,
            "ecosystem": "npm",
            "complete": False,
            "error_type": type(error).__name__,
        }
        result = 2
    else:
        result = 1 if report["findings"] else 0
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report))
    return result


if __name__ == "__main__":
    sys.exit(main())
