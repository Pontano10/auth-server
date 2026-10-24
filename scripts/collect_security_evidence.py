"""Collect current reports; missing/failed runs never become successful checks."""
import argparse
from collections import Counter
import datetime as dt
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER_ROOT = ROOT / "apps/auth-server"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def junit(paths):
    paths = list(paths)
    totals = dict(tests=0, failures=0, errors=0, skipped=0)
    suites = []
    for path in paths:
        report = ET.parse(path).getroot()
        # Surefire writes one testsuite; Playwright writes a testsuites container.
        values = {key: int(report.get(key, "0")) for key in totals}
        suites.append(dict(name=report.get("name"), **values))
        for key, value in values.items():
            totals[key] += value
    status = ("failed" if totals["failures"] or totals["errors"] else
              "passed" if totals["tests"] > totals["skipped"] else "not_run")
    return dict(status=status, **totals, suites=suites, report_files=len(paths))


def passkey_browser(directory):
    runs = []
    for format in ("OPAQUE", "JWT"):
        path = directory / f"passkeys-{format.lower()}-junit.xml"
        report = junit([path]) if path.is_file() else dict(status="incomplete")
        runs.append(dict(format=format, **report))
    complete = all(r["status"] == "passed" and r.get("tests", 0) >= 3 and r.get("skipped", 0) == 0 for r in runs)
    return dict(status="passed" if complete else "incomplete", runs=runs,
                tests=sum(r.get("tests", 0) for r in runs), authenticator="Chromium virtual CTAP2; physical platforms not verified")


def playwright(path):
    if not path.is_file():
        return dict(status="not_run")
    report = read_json(path)
    stats = report.get("stats", {})
    errors = report.get("errors", [])
    status = ("failed" if stats.get("unexpected", 0) or errors else
              "passed" if stats.get("expected", 0) > 0 else "not_run")
    return dict(status=status, stats=stats, run_errors=len(errors))


def independent_consumer(path):
    if not path.is_file():
        return dict(status="not_run")
    report = read_json(path)
    cases = report.get("tests", [])
    consumer_ids = [case.get("consumerProcessId") for case in cases]
    independent = (report.get("independentProcess") is True and
                   type(report.get("opProcessId")) is int and
                   type(report.get("workerProcessId")) is int and
                   report["opProcessId"] != report["workerProcessId"] and
                   all(type(pid) is int and pid > 0 and pid not in
                       (report["opProcessId"], report["workerProcessId"]) for pid in consumer_ids))
    passed = sum(case.get("passed") is True for case in cases)
    complete = len(cases) >= 11 and len({case.get("name") for case in cases}) == len(cases)
    return dict(status="passed" if independent and complete and passed == len(cases) else "failed",
                tests=len(cases), passed=passed, independent_processes=independent,
                validator=report.get("validator"))


def validate_oidc_interop_report(report):
    try:
        return _validate_oidc_interop_report(report)
    except (ValueError, KeyError, TypeError, AttributeError):
        return dict(status="failed", format=None, cases=0, independent_processes=False)


def _validate_oidc_interop_report(report):
    manifest = read_json(ROOT / "config/oidc/interop-cases.json")
    processes = report.get("processes", {})
    cases = report.get("cases", [])
    names = [case.get("id") for case in cases]
    observations = report.get("rp_observations", {})
    counts = observations.get("counts", [])
    backchannel = observations.get("backchannel", {})
    valid = (report.get("status") == "passed" and report.get("official_suite") == "not_run"
             and report.get("format") in manifest["formats"]
             and set(report.get("validators", [])) == set(manifest["validators"])
             and set(processes) == {"op", "rp", "api", "driver"}
             and all(type(pid) is int and pid > 0 for pid in processes.values())
             and len(set(processes.values())) == 4
             and set(names) == set(manifest["required_cases"]) and len(set(names)) == len(names)
             and all(case.get("passed") is True for case in cases)
             and all(case.get("rejection_type") == manifest["required_rejections"][case["id"]]
                     for case in cases if case.get("id") in manifest["required_rejections"])
             and observations.get("processId") == processes.get("rp")
             and all(type(backchannel.get(name)) is int and backchannel[name] > 0
                     for name in ("received", "terminated", "duplicates", "unavailable"))
             and len(counts) == 4
             and all(type(item.get(name)) is int and item[name] >= 0 for item in counts
                     for name in ("token", "jwks", "userinfo", "discovery"))
             and all(sum(item[name] for item in counts) > 0 for name in ("token", "jwks", "userinfo", "discovery")))
    return dict(status="passed" if valid else "failed", format=report.get("format"),
                cases=len(cases), independent_processes=valid)


def oidc_interop(path):
    if not path.is_file():
        return dict(status="not_run")
    report = read_json(path)
    runs = [validate_oidc_interop_report(run) for run in report.get("runs", [])]
    valid = (report.get("status") == "passed" and len(runs) == 2
             and {run["format"] for run in runs} == {"OPAQUE", "JWT"}
             and all(run["status"] == "passed" for run in runs))
    return dict(status="passed" if valid else "failed", runs=runs,
                cases=sum(run["cases"] for run in runs))


def oidc_official(path):
    if not path.is_file():
        return dict(status="not_run")
    # Reuse the strict profile/module validator, including when this collector is loaded by path.
    import importlib.util
    spec = importlib.util.spec_from_file_location("official_results", ROOT / "scripts/collect_oidc_official.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        report = read_json(path)
        profile = read_json(ROOT / "config/oidc/conformance-profile.json")
        lock = read_json(ROOT / "config/oidc/conformance-suite.lock.json")
        runs = report["runs"]
        if (report["status"] != "passed" or report["official_suite"] != "executed_locally"
                or report["certification"] != "not_requested" or len(runs) != 2
                or {r["access_token_format"] for r in runs} != {"OPAQUE", "JWT"}):
            raise ValueError("Incomplete official aggregate")
        for run in runs:
            reconstructed = dict(run, official_suite="executed", certification=report["certification"],
                                 completed=True, accepted=True)
            reconstructed["plans"] = [dict(p, applicable_modules=p["modules"]) for p in run["plans"]]
            module.validate(reconstructed, profile, lock)
        counts = Counter(m["result"] for r in runs for p in r["plans"] for m in p["modules"])
        return dict(status="passed", runs=2, modules=sum(counts.values()), results=dict(counts),
                    review_required=True, certified=False)
    except (ValueError, KeyError, TypeError):
        return dict(status="failed")


def portal_unit_tests(path):
    if path is None:
        return dict(status="not_collected")
    log = path.read_text(encoding="utf-8-sig", errors="replace")
    log = re.sub(r"\x1b\[[0-9;]*m", "", log)
    matches = re.findall(r"^\s*Tests\s+(\d+) passed\s+\((\d+)\)", log, re.MULTILINE)
    if not matches:
        return dict(status="incomplete")
    passed, total = map(int, matches[-1])
    return dict(status="passed" if passed == total else "failed", passed=passed, total=total)


def source_inventory(projects):
    inventory = []
    for project in projects:
        paths = [path for folder in ("src", "scripts", "e2e", "config")
                 for path in (project / folder).rglob("*")
                 if not any(part in ("node_modules", "__pycache__", "test-results") for part in path.parts)]
        paths += [project / name for name in ("pom.xml", "package.json", "package-lock.json", "db/schema.sql")]
        for path in sorted(p for p in paths if p.is_file()):
            inventory.append(dict(path=str(path.relative_to(project.parent)),
                                  sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    return inventory


def verification_passed(result):
    report_names = ("server", "postgresql", "library", "server_browser", "portal_unit", "portal_mock", "portal_server")
    statuses = [result[name]["status"] for name in report_names]
    if "independent_consumer" in result:
        statuses.append(result["independent_consumer"]["status"])
    if "portal_server_jwt" in result:
        statuses.append(result["portal_server_jwt"]["status"])
    if "oidc_interop" in result:
        statuses.append(result["oidc_interop"]["status"])
    if "oidc_official" in result:
        statuses.append(result["oidc_official"]["status"])
    if "passkeys_browser" in result:
        statuses.append(result["passkeys_browser"]["status"])
    checks = {check["check"] for check in result["runner_checks"]}
    required = ["server", "library"]
    for check, report in (("postgresql", "postgresql"), ("portal-e2e", "portal_mock"),
                          ("portal-test", "portal_unit"), ("server-browser", "server_browser"),
                          ("portal-e2e-server", "portal_server"),
                          ("portal-e2e-server-jwt", "portal_server_jwt"),
                          ("server-browser", "independent_consumer"),
                          ("oidc-interop", "oidc_interop"), ("oidc-official", "oidc_official"),
                          ("passkeys-browser", "passkeys_browser")):
        if check in checks:
            required.append(report)
    secrets_complete = all(result["secrets"][name]["status"] == "passed"
                           for name in result["secrets"] if f"secrets-{name}" in checks)
    return (result["runner_passed"] and result["reports_complete"] and secrets_complete and
            all(result.get(name, {}).get("status") == "passed" for name in required) and
            not any(status in ("failed", "incomplete") for status in statuses))


def collect(root, portal, library, portal_log=None, runner_checks=None):
    server = root / "apps/auth-server"
    security = server / "target/security"
    checks_path = runner_checks if runner_checks is not None else security / "checks.json"
    checks = read_json(checks_path)
    osv = {name: read_json(security / file) for name, file in
           (("server", "osv.json"), ("library", "osv-library.json"))}
    if any(check["check"] == "oidc-interop" for check in checks):
        osv["oidc-rp"] = read_json(security / "oidc-rp-osv.json")
    bugs_root = ET.parse(server / "target/spotbugsXml.xml").getroot()
    bugs = bugs_root.findall("BugInstance")
    analysis_errors = bugs_root.find("Errors")
    static_complete = (analysis_errors is None or
                       not int(analysis_errors.get("errors", "0")) and
                       not int(analysis_errors.get("missingClasses", "0")))
    coverage = {}
    for counter in ET.parse(server / "target/site/jacoco/jacoco.xml").getroot().findall("counter"):
        covered, missed = int(counter.get("covered")), int(counter.get("missed"))
        coverage[counter.get("type")] = dict(covered=covered, missed=missed,
            percent=round(100 * covered / (covered + missed), 3) if covered + missed else None)
    result = dict(
        collected_at_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
        projects=[str(server), str(library), str(portal)],
        runner_checks=checks,
        runner_checks_file=str(checks_path.resolve()),
        runner_passed=bool(checks) and all(check["exit_code"] == 0 for check in checks),
        server=junit(sorted((server / "target/surefire-reports").glob("TEST-*.xml"))),
        postgresql=junit(sorted((root / "apps/auth-server/target/postgresql-reports").glob("TEST-*.xml"))),
        library=junit(sorted((library / "target/surefire-reports").glob("TEST-*.xml"))),
        server_browser=junit([root / "apps/auth-server/target/e2e/junit.xml"] if
                             (root / "apps/auth-server/target/e2e/junit.xml").is_file() else []),
        passkeys_browser=(passkey_browser(root / "apps/auth-server/target/e2e")
                          if any(c["check"] == "passkeys-browser" for c in checks) else dict(status="not_requested")),
        independent_consumer=(independent_consumer(root / "apps/auth-server/target/e2e/consumer-observations.json")
                              if any(c["check"] == "server-browser" for c in checks) else dict(status="not_requested")),
        oidc_interop=(oidc_interop(root / "apps/auth-server/target/e2e/oidc-interop.json")
                      if any(c["check"] == "oidc-interop" for c in checks) else dict(status="not_requested")),
        oidc_official=(oidc_official(root / "apps/auth-server/target/e2e/oidc-official.json")
                      if any(c["check"] == "oidc-official" for c in checks) else dict(status="not_requested")),
        portal_unit=portal_unit_tests(portal_log),
        portal_mock=playwright(portal / "docs/audit/playwright-mock.json"),
        portal_server=playwright(portal / "docs/audit/playwright-server.json"),
        portal_server_jwt=(playwright(portal / "docs/audit/playwright-server-jwt.json")
                           if any(c["check"] == "portal-e2e-server-jwt" for c in checks) else dict(status="not_requested")),
        coverage=coverage,
        coverage_requirement=dict(LINE=90, BRANCH=90),
        spotbugs=dict(complete=static_complete, total=len(bugs),
                      by_priority=dict(Counter(bug.get("priority") for bug in bugs))),
        osv=osv,
        secrets={name: dict(status="not_run") if not (security / f"secrets-{name}.json").is_file()
                 else dict(status="passed" if not read_json(security / f"secrets-{name}.json")
                           else "failed", findings=len(read_json(security / f"secrets-{name}.json")))
                 for name in ("auth-server", "auth-rs-lib", "portal-admin")},
        source_files=source_inventory([server, library, portal]),
        oidc_certified=False,
        deployed_system_verified=False,
        limitations=["Reports describe their own execution timestamps; source hashes identify collection time.",
                     "No committed-history scan is inferred from directory secret scans.",
                     "No official OIDC certification or deployed-system test was executed."])
    result["reports_complete"] = static_complete and all(report.get("complete") is True for report in osv.values())
    result["verification_passed"] = verification_passed(result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--portal-directory", type=Path, default=ROOT / "apps/portal-admin")
    parser.add_argument("--library-directory", type=Path, default=ROOT / "libs/auth-rs-lib")
    parser.add_argument("--output-directory", type=Path, default=SERVER_ROOT / "target/security/evidence")
    parser.add_argument("--portal-test-log", type=Path)
    parser.add_argument("--runner-checks", type=Path,
                        help="Explicit checks file for documented staged verification; never overwrites the original run.")
    args = parser.parse_args()
    result = collect(ROOT, args.portal_directory.resolve(), args.library_directory.resolve(),
                     args.portal_test_log, args.runner_checks)
    args.output_directory.mkdir(parents=True, exist_ok=True)
    output = args.output_directory / "evidence-summary.json"
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(dict(output=str(output.resolve()), runner_passed=result["runner_passed"],
                         verification_passed=result["verification_passed"],
                         reports_complete=result["reports_complete"],
                         server_tests=result["server"]["tests"],
                         postgresql_tests=result["postgresql"]["tests"])))
    return 0 if result["verification_passed"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, ET.ParseError) as error:
        raise SystemExit(f"Evidence collection incomplete: {error}")
