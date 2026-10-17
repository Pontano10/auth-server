"""Collect both independent-client runs, rejecting partial/stale-format acceptance."""
import argparse
import json
from pathlib import Path
import sys

from collect_security_evidence import read_json, validate_oidc_interop_report, oidc_interop


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, nargs="+")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        runs = [read_json(path) for path in args.reports]
        validations = [validate_oidc_interop_report(run) for run in runs]
        valid = (len(runs) == 2 and {run["format"] for run in runs} == {"OPAQUE", "JWT"}
                 and all(item["status"] == "passed" for item in validations))
        result = dict(status="passed" if valid else "failed", official_suite="not_run", runs=runs)
    except (ValueError, KeyError, OSError, TypeError) as error:
        result = dict(status="failed", error_type=type(error).__name__, runs=[])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(oidc_interop(args.output)))
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
