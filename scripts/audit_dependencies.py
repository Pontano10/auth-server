"""Check a resolved Maven dependency tree against OSV (Python 3.11+, no packages).

Only public Maven coordinates are sent. Exit 1 for findings, 2 for incomplete scans.
The result is a point-in-time advisory lookup, not a guarantee of vulnerability absence.
"""
import argparse
import datetime
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tree", type=Path)
    parser.add_argument("--output", type=Path, default=Path("apps/auth-server/target/security/osv.json"))
    parser.add_argument("--include-owned-public-group", action="append", default=[],
                        help="Explicitly include a verified public es.construk group")
    args = parser.parse_args()
    dependencies = set()
    excluded = set()
    for line in args.tree.read_text(encoding="utf-8-sig").splitlines():
        match = re.search(r"([\w.\-]+):([\w.\-]+):(?:jar|pom|war):([^\s]+)", line)
        if not match:
            continue
        group, artifact, tail = match.groups()
        parts = tail.split(":")
        # dependency:tree can include a classifier before the version.
        version = parts[-2] if parts[-1] in {"compile", "runtime", "test", "provided", "system"} else parts[-1]
        coordinate = (f"{group}:{artifact}", version)
        if group.startswith("es.construk") and group not in args.include_owned_public_group:
            excluded.add(coordinate)
        else:
            dependencies.add(coordinate)
    if not dependencies:
        raise ValueError("No public dependencies parsed; scan would be incomplete")
    coordinates = sorted(dependencies)
    findings = []
    for offset in range(0, len(coordinates), 100):
        batch = coordinates[offset:offset + 100]
        payload = {"queries": [{"package": {"ecosystem": "Maven", "name": name}, "version": version}
                               for name, version in batch]}
        request = urllib.request.Request("https://api.osv.dev/v1/querybatch",
                                         data=json.dumps(payload).encode(),
                                         headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=45) as response:
            results = json.load(response)["results"]
        if len(results) != len(batch):
            raise ValueError("OSV returned an incomplete batch")
        for (name, version), result in zip(batch, results):
            for vuln in result.get("vulns", []):
                findings.append({"package": name, "version": version, "id": vuln["id"],
                                 "url": "https://osv.dev/vulnerability/" + vuln["id"]})
    report = {"scanned_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "source": "https://api.osv.dev/v1/querybatch", "complete": True,
              "packages_checked": len(coordinates), "excluded_private_coordinates": sorted(excluded),
              "findings": findings}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Checked {len(coordinates)} public coordinates; {len(findings)} advisory matches; report: {args.output}")
    for item in findings:
        print(f"{item['package']}:{item['version']} {item['id']}")
    return 1 if findings else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, urllib.error.URLError) as error:
        print(f"Dependency scan incomplete: {error}", file=sys.stderr)
        sys.exit(2)
