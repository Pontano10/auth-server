#!/usr/bin/env python3
"""Decides which CI jobs a pull request needs from the files it changes.

Reads one path per line on stdin and prints `name=true|false` lines for $GITHUB_OUTPUT.
Areas:
  server  apps/auth-server, the root Maven build        -> verify, postgresql, browser flows
  sdk     libs, test-apps                               -> sdk, sdk-java8, consumer
  portal  apps/portal-admin, the npm workspace          -> portal
  e2e     tests/e2e and the browser scripts             -> browser jobs
  code    anything that is not documentation            -> security
Documentation (docs/, any Markdown, licence texts, images under docs/) needs no job. A path this
script does not recognise turns every area on: running too much is safe, too little is not.
"""
import re
import sys

AREAS = ("server", "sdk", "portal", "e2e")

DOCUMENTATION = re.compile(r"^(docs/.*|.*\.md|LICENSE|NOTICE|\.gitattributes|\.gitignore)$")

RULES = (
    (re.compile(r"^(apps/auth-server/|pom\.xml$|mvnw(\.cmd)?$|\.mvn/|config/)"), ("server",)),
    (re.compile(r"^(libs/|test-apps/)"), ("sdk",)),
    (re.compile(r"^apps/portal-admin/"), ("portal",)),
    (re.compile(r"^(package(-lock)?\.json|\.npmrc|\.node-version)$"), ("portal", "e2e")),
    (re.compile(r"^(tests/e2e/|scripts/verify_(browser|cluster)[^/]*$)"), ("e2e",)),
    # Dashboards, alert rules and load tests are checked by the security job only.
    (re.compile(r"^(deploy/monitoring/|tests/carga/)"), ()),
)


def scope(paths):
    """Returns {area: bool} plus `code`: whether anything other than documentation changed."""
    result = dict.fromkeys(AREAS, False)
    result["code"] = False
    for path in paths:
        if not path or DOCUMENTATION.match(path):
            continue
        result["code"] = True
        for pattern, areas in RULES:
            if pattern.match(path):
                for area in areas:
                    result[area] = True
                break
        else:
            return dict.fromkeys((*AREAS, "code"), True)
    return result


def main():
    for name, value in scope(line.strip() for line in sys.stdin).items():
        print(f"{name}={'true' if value else 'false'}")


if __name__ == "__main__":
    main()
