#!/usr/bin/env bash
# Prints the platform version declared by the auth-server module (REL-01).
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -c 'import xml.etree.ElementTree as E; print(E.parse("apps/auth-server/pom.xml").findtext("{http://maven.apache.org/POM/4.0.0}version"))'
