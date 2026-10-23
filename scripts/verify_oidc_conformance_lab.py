"""Compile first, then exercise an already prepared HTTPS lab and stop its JVM."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from prepare_oidc_conformance import ROOT, private_directory, read_json


def verify(directory, node):
    directory = private_directory(directory)
    node = shutil.which(node)
    if not node:
        raise ValueError("Node runtime is required")
    server_root = ROOT / "apps" / "auth-server"
    target = server_root / "target"
    dependencies = (target / "oidc-lab-classpath.txt").read_text().strip()
    classpath = os.pathsep.join([str(target / "test-classes"), str(target / "classes"), dependencies])
    java = shutil.which("java")
    if not java:
        raise ValueError("JDK is required")
    agent = next((item for item in dependencies.split(os.pathsep)
                  if Path(item).name.startswith("mockito-core-") and item.endswith(".jar")), None)
    if not agent:
        raise ValueError("Mockito agent is missing from the test classpath")
    lab = read_json(directory / "lab.private.json")
    # Reusing stale results must not conceal a failed startup or interrupted smoke.
    for filename in ("ready", "smoke-results.json"):
        (directory / filename).unlink(missing_ok=True)
    with (directory / "server.private.log").open("w", encoding="utf-8") as log:
        server = subprocess.Popen([java, "-javaagent:" + agent, "-Xshare:off", "-cp", classpath, "es.construk.authserver.ConformanceLabServer",
                                   str(directory / "lab.private.json")], cwd=server_root, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 90
            while not (directory / "ready").is_file():
                if server.poll() is not None:
                    raise RuntimeError("Isolated conformance server failed; inspect its private log")
                if time.monotonic() > deadline:
                    raise RuntimeError("Isolated conformance server startup timed out")
                time.sleep(0.2)
            if (directory / "ready").read_text() != lab["issuer"]:
                raise RuntimeError("Unexpected lab issuer")
            env = dict(os.environ, NODE_EXTRA_CA_CERTS=str(directory / "server.crt"))
            # Never inherit a process-wide TLS bypass from a developer shell.
            env.pop("NODE_TLS_REJECT_UNAUTHORIZED", None)
            completed = subprocess.run([node, str(server_root / "e2e" / "conformance" / "smoke.mjs"), str(directory)],
                                       cwd=server_root, env=env, timeout=120)
            return completed.returncode
        finally:
            server.terminate()
            try:
                server.wait(timeout=15)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab-directory", type=Path, required=True)
    parser.add_argument("--node", default="node")
    args = parser.parse_args()
    try:
        return verify(args.lab_directory, args.node)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        message = str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__
        print(message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
