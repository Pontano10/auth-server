"""Validate local official suite results and export a credential-free acceptance report."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {"PASSED", "WARNING", "REVIEW", "SKIPPED"}


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def validate(report, profile, lock):
    if (report.get("revision") != lock["revision"] or report.get("official_suite") != "executed"
            or report.get("completed") is not True or report.get("accepted") is not True
            or report.get("certification") != "not_requested" or report.get("harness_error")
            or report.get("access_token_format") not in {"OPAQUE", "JWT"}):
        raise ValueError("Incomplete or incompatible official suite run")
    configured = {p["name"]: p for p in profile["plans"]}
    processes = report.get("processes", {})
    if (set(processes) != {"op", "suite", "driver"}
            or any(type(pid) is not int or pid <= 0 for pid in processes.values())
            or len(set(processes.values())) != 3):
        raise ValueError("OP, official suite and driver must be independent processes")
    plans = report["plans"]
    if len(plans) != len(configured) or {p["name"] for p in plans} != set(configured):
        raise ValueError("Missing or duplicate official plan")
    identifiers = []
    for plan in plans:
        expected = {m["name"]: m for p in lock["plans"] if p["name"] == plan["name"]
                    for m in p["modules"] if m["name"] not in profile["static_client_exclusions"]}
        listed, ran = plan["applicable_modules"], plan["modules"]
        for modules in (listed, ran):
            names = [m["name"] for m in modules]
            if len(names) != len(expected) or set(names) != set(expected):
                raise ValueError("Missing, unexpected or duplicate official module")
        settings = configured[plan["name"]]
        if plan["variant"] != settings["variant"]:
            raise ValueError("Official plan variant differs from profile")
        variants = {m["name"]: m["variant"] for m in listed}
        for module in ran:
            merged = dict(settings["variant"], **module["variant"])
            required = dict(settings["variant"], **expected[module["name"]]["fixed_variant"])
            if merged != required or module["variant"] != variants[module["name"]]:
                raise ValueError("Official module variant differs from profile")
            if (module.get("harness_error") or module.get("status") != "FINISHED"
                    or module.get("result") not in ALLOWED):
                raise ValueError("Failed, interrupted or unfinished official module")
            if module["result"] == "REVIEW" and not module.get("browser_evidence"):
                raise ValueError("Review lacks actual browser evidence")
            identifiers.append(module["id"])
    if len(set(identifiers)) != len(identifiers):
        raise ValueError("Reused module instance identifier")
    return True


def collect(paths):
    profile = read(ROOT / "config/oidc/conformance-profile.json")
    lock = read(ROOT / "config/oidc/conformance-suite.lock.json")
    runs = []
    for path in paths:
        path = Path(path).resolve(strict=True)
        if not path.is_relative_to((ROOT / ".tmp").resolve()):
            raise ValueError("Raw official suite results must remain in .tmp")
        report = read(path)
        validate(report, profile, lock)
        public = {k: report[k] for k in ("revision", "access_token_format", "started_at", "finished_at", "public_tls_verified", "processes")}
        public["raw_report_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        public["suite_jar_sha256"] = report["suite_jar_sha256"]
        public["plans"] = []
        for plan in report["plans"]:
            modules = []
            for item in plan["modules"]:
                events_path = path.parent / (item["id"] + ".events.private.json")
                events = read(events_path)
                if any(e.get("result") == "FAILURE" for e in events):
                    raise ValueError("Official events contain a failure")
                module = {k: item[k] for k in ("name", "id", "variant", "status", "result")}
                module["events_sha256"] = hashlib.sha256(events_path.read_bytes()).hexdigest()
                # Raw event configuration/HTTP responses/tokens and images are never exported.
                module["observations"] = [{"condition": e.get("src"), "result": e["result"]}
                                          for e in events if e.get("result") in {"WARNING", "REVIEW", "SKIPPED"}]
                module["browser_evidence"] = []
                for image in item.get("browser_evidence", []):
                    image_path = (path.parent / image["file"]).resolve(strict=True)
                    if image_path.parent != path.parent or hashlib.sha256(image_path.read_bytes()).hexdigest() != image["sha256"]:
                        raise ValueError("Missing or modified actual browser evidence")
                    module["browser_evidence"].append({k: image[k] for k in ("sha256", "screen", "review")})
                modules.append(module)
            public["plans"].append({"name": plan["name"], "id": plan["id"], "variant": plan["variant"],
                                    "modules": modules, "results": dict(Counter(m["result"] for m in modules))})
        runs.append(public)
    if len(runs) != 2 or {r["access_token_format"] for r in runs} != {"OPAQUE", "JWT"}:
        raise ValueError("One complete official run is required for each token format")
    return {"schema_version": 1, "status": "passed", "official_suite": "executed_locally",
            "certification": "not_requested", "review_required": True,
            "tester_build": "Pinned upstream sources, documented build-only command; upstream unit tests not run",
            "mongodb_image": "mongo@sha256:b415b12f638e2685d06c58ab7fb5943577c50fadec6d9340ef67d21aeac72070",
            "static_client_exclusions": profile["static_client_exclusions"], "runs": runs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    # Never retain a previous pass when current collection fails.
    args.output.unlink(missing_ok=True)
    try:
        result = collect(args.reports)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (ValueError, KeyError, TypeError, OSError):
        print("Official suite collection failed; inspect the private raw reports.")
        return 1
    print("Official suite: two complete local runs, with warnings/skips/manual review retained.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
