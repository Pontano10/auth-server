const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const repository = path.resolve(__dirname, "../../../..");
const root = path.join(repository, "apps", "auth-server");
const output = path.join(root, "target", "e2e");
fs.mkdirSync(output, { recursive: true });
const classpath = [
  path.join(root, "target", "test-classes"),
  path.join(root, "target", "classes"),
  fs
    .readFileSync(path.join(root, "target", "e2e-classpath.txt"), "utf8")
    .trim(),
].join(path.delimiter);
// A previous fixture must not satisfy the readiness probe before this JVM seeds its DB.
const staleFixtureFiles = [
  "fixture.json",
  "mail-recovery.txt",
  "mail-recovery-mfa.txt",
  "static/e2e-callback.html",
  "static/assets/branding.json",
];
// Native WebAuthn runs have their own JUnit reports and must preserve the consumer proof.
if (process.env.AUTH_E2E_PASSKEYS !== "true")
  staleFixtureFiles.push("consumer-observations.json");
for (const file of staleFixtureFiles) {
  fs.rmSync(path.join(output, file), { force: true });
}
const java = process.env.JAVA_HOME
  ? path.join(
      process.env.JAVA_HOME,
      "bin",
      process.platform === "win32" ? "java.exe" : "java",
    )
  : "java";
const mockitoAgent = classpath
  .split(path.delimiter)
  .find((file) => /mockito-core-[^/\\]+\.jar$/.test(file));
if (!mockitoAgent)
  throw new Error("Mockito agent is missing from the test classpath");
const child = spawn(
  java,
  [
    `-javaagent:${mockitoAgent}`,
    "-Xshare:off",
    "-cp",
    classpath,
    "es.construk.authserver.BrowserE2eServer",
    process.env.AUTH_E2E_PORT || "18881",
    output,
  ],
  { cwd: root, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] },
);
const log = fs.createWriteStream(path.join(output, "server.log"));
child.stdout.pipe(log);
child.stderr.pipe(log);
child.stdout.pipe(process.stdout);
child.stderr.pipe(process.stderr);
child.on("error", (error) => {
  console.error(error);
  process.exitCode = 1;
});
child.on("exit", (code) => {
  log.end();
  process.exit(code ?? 1);
});
for (const signal of ["SIGINT", "SIGTERM"])
  process.on(signal, () => child.kill());
