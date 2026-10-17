// Runs the current server only against its isolated H2 fixture; prints no credentials/cookies.
const fs = require("node:fs");
const path = require("node:path");
const net = require("node:net");
const { spawn } = require("node:child_process");
const { setTimeout: delay } = require("node:timers/promises");

async function main() {
  const root = path.resolve(__dirname, "../..");
  const output = path.resolve(root, process.argv[2] ?? ".tmp/oidc-deep-review-http");
  fs.mkdirSync(output, { recursive: true });
  const fixturePath = path.join(output, "fixture.json");
  if (fs.existsSync(fixturePath))
    throw new Error("Use a fresh diagnostic output directory");
  const listener = net.createServer();
  await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));
  const port = listener.address().port;
  await new Promise((resolve) => listener.close(resolve));
  const classpath = [
    path.join(root, "target/test-classes"),
    path.join(root, "target/classes"),
    fs.readFileSync(path.join(root, "target/e2e-classpath.txt"), "utf8").trim(),
  ].join(path.delimiter);
  const agent = classpath
    .split(path.delimiter)
    .find((entry) => /mockito-core-[^/\\]+\.jar$/.test(entry));
  const java = process.env.JAVA_HOME
    ? path.join(process.env.JAVA_HOME, "bin/java.exe")
    : "java";
  const log = fs.createWriteStream(path.join(output, "server.log"));
  const child = spawn(
    java,
    [
      `-javaagent:${agent}`,
      "-Xshare:off",
      "-cp",
      classpath,
      "es.construk.authserver.BrowserE2eServer",
      String(port),
      output,
    ],
    { cwd: root, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] },
  );
  let exited = false;
  child.once("exit", () => {
    exited = true;
  });
  child.stdout.pipe(log, { end: false });
  child.stderr.pipe(log, { end: false });
  try {
    const deadline = Date.now() + 45_000;
    while (!fs.existsSync(fixturePath)) {
      if (exited || Date.now() > deadline)
        throw new Error(
          "Isolated fixture failed to become ready; inspect server.log",
        );
      await delay(250);
    }
    const issuer = JSON.parse(fs.readFileSync(fixturePath, "utf8")).issuer;
    const results = [];
    for (const username of ["alice", "missing-audit-user"]) {
      const loginPage = await fetch(issuer + "/login.html", {
        redirect: "manual",
      });
      if (loginPage.status !== 200)
        throw new Error("Could not obtain fixture login page");
      const cookies = loginPage.headers
        .getSetCookie()
        .map((cookie) => cookie.split(";")[0]);
      const csrfCookie = cookies.find((cookie) =>
        cookie.startsWith("XSRF-TOKEN="),
      );
      if (!csrfCookie) throw new Error("Missing CSRF cookie");
      const response = await fetch(issuer + "/login", {
        method: "POST",
        redirect: "manual",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: cookies.join("; "),
        },
        body: new URLSearchParams({
          client_id: "missing-audit-client",
          username,
          password: "wrong-password",
          _csrf: decodeURIComponent(csrfCookie.slice("XSRF-TOKEN=".length)),
        }),
      });
      results.push({
        case:
          username === "alice"
            ? "unknown_client_existing_user"
            : "unknown_client_unknown_user",
        status: response.status,
        location: response.headers.get("location"),
      });
      await response.arrayBuffer();
    }
    fs.writeFileSync(
      path.join(output, "results.json"),
      JSON.stringify({ isolated_h2: true, cases: results }, null, 2) + "\n",
    );
    console.log(JSON.stringify({ isolated_h2: true, cases: results }));
  } finally {
    if (!exited) {
      const stopped = new Promise((resolve) => child.once("exit", resolve));
      child.kill();
      await stopped;
    }
    log.end();
  }
}
main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
