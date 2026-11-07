// Run the pinned, unmodified OpenID Foundation suite against the isolated HTTPS OP.
// Suite logs/configurations can contain credentials and stay under .tmp/.
import { spawn, execFileSync } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, request } from "@playwright/test";

const root = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../..",
);
const repositoryRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../..",
);
const javaHome = process.env.AUTH_MONO_JAVA25_HOME ?? process.env.JAVA_HOME;
const javaExecutable = javaHome
  ? path.resolve(
      javaHome,
      "bin",
      process.platform === "win32" ? "java.exe" : "java",
    )
  : "java";
const directory = fs.realpathSync(process.argv[2]);
if (
  !directory.startsWith(
    fs.realpathSync(path.join(repositoryRoot, ".tmp")) + path.sep,
  )
)
  throw new Error(
    "Official suite inputs must be in a private .tmp child directory",
  );
const source = path.resolve(repositoryRoot, ".tmp/oidc-conformance-suite");
const lab = JSON.parse(
  fs.readFileSync(path.join(directory, "lab.private.json"), "utf8"),
);
const profile = JSON.parse(
  fs.readFileSync(
    path.join(repositoryRoot, "config/oidc/conformance-profile.json"),
    "utf8",
  ),
);
const lock = JSON.parse(
  fs.readFileSync(
    path.join(repositoryRoot, "config/oidc/conformance-suite.lock.json"),
    "utf8",
  ),
);
const config = JSON.parse(
  fs.readFileSync(path.join(directory, "suite-config.private.json"), "utf8"),
);
const selected = new Set(process.argv.slice(3));
const resultPath = path.join(directory, "official-results.json");
fs.rmSync(resultPath, { force: true });
const children = [],
  logs = [],
  results = [];
const report = {
  revision: lock.revision,
  official_suite: "running",
  certification: "not_requested",
  suite_jar_sha256: createHash("sha256")
    .update(fs.readFileSync(path.join(source, "target/fapi-test-suite.jar")))
    .digest("hex"),
  suite_unit_tests: "not_run; upstream documented build-only command",
  access_token_format: lab.access_token_format,
  started_at: new Date().toISOString(),
  environment: "loopback HTTPS, ephemeral H2 and isolated MongoDB, mocked mail",
  public_tls_verified: false,
  plans: results,
};
let browser, api;
let lastLoginSubmit = 0;
function save() {
  fs.writeFileSync(resultPath, JSON.stringify(report, null, 2) + "\n");
}
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
function launch(args, name) {
  const child = spawn(javaExecutable, args, {
    cwd: root,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
  });
  child.on("error", () => {
    child.launchFailed = true;
  });
  children.push(child);
  const log = fs.createWriteStream(path.join(directory, name + ".private.log"));
  logs.push(log);
  child.stdout.pipe(log);
  child.stderr.pipe(log);
  return child;
}
async function ready(url, child) {
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    if (child.launchFailed || child.exitCode !== null)
      throw new Error("Local process exited during startup");
    try {
      if ((await api.get(url)).status() === 200) return;
    } catch {
      /* readiness */
    }
    await delay(1000);
  }
  throw new Error("Local process readiness timed out");
}
async function waitForSeededLab(child) {
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    if (child.launchFailed || child.exitCode !== null)
      throw new Error("Local process exited before lab initialization");
    if (fs.existsSync(path.join(directory, "ready"))) return;
    await delay(100);
  }
  throw new Error("Local lab initialization timed out");
}
async function call(route, method = "get", data) {
  const response = await api[method](
    lab.suite_base_url + "/api/" + route,
    data === undefined ? {} : { data },
  );
  if (!response.ok()) {
    fs.writeFileSync(
      path.join(directory, "api-error.private.txt"),
      await response.text(),
    );
    throw new Error(
      "Official suite API failed: " +
        route.split("?")[0] +
        " HTTP " +
        response.status(),
    );
  }
  const content = await response.text();
  return content ? JSON.parse(content) : null;
}
async function drive(page, url, item, method = "GET") {
  // This URL comes directly from the official module; never rewrite test parameters.
  let postRoute;
  if (method === "POST") {
    const target = new URL(url);
    postRoute = (route) =>
      route.continue({
        method: "POST",
        url: target.origin + target.pathname,
        postData: target.searchParams.toString(),
        headers: {
          ...route.request().headers(),
          "Content-Type": "application/x-www-form-urlencoded",
        },
      });
    await page.route(url, postRoute);
  } else if (method !== "GET")
    throw new Error("Unsupported official front-channel method");
  const response = await page.goto(url);
  if (postRoute) await page.unroute(url, postRoute);
  (item.front_channel_methods ??= []).push(method);
  const placeholders = (await call("log/" + item.id + "/images")).filter(
    (image) => image.upload,
  );
  async function capture(screen) {
    const png = await page.screenshot({ fullPage: true });
    for (const image of placeholders.splice(0)) {
      const filename = item.id + "-" + image.upload + ".private.png";
      fs.writeFileSync(path.join(directory, filename), png);
      const uploaded = await api.post(
        lab.suite_base_url + "/api/log/" + item.id + "/images/" + image.upload,
        {
          data: "data:image/png;base64," + png.toString("base64"),
          headers: { "Content-Type": "text/plain" },
        },
      );
      if (!uploaded.ok())
        throw new Error("Actual browser evidence upload failed");
      (item.browser_evidence ??= []).push({
        file: filename,
        sha256: createHash("sha256").update(png).digest("hex"),
        screen,
        review: "required",
      });
    }
  }
  if (
    [
      "oidcc-ensure-registered-redirect-uri",
      "oidcc-ensure-request-object-with-redirect-uri",
    ].includes(item.name) &&
    placeholders.length &&
    new URL(page.url()).origin === new URL(lab.issuer).origin &&
    response?.status() === 400
  ) {
    await capture("unregistered redirect rejected locally with HTTP 400");
    return;
  }
  for (let i = 0; i < 12; i++) {
    const current = new URL(page.url());
    if (current.origin === lab.suite_base_url) return;
    if (current.pathname.endsWith("/login.html")) {
      // Capture the actual requested login screen before filling any credentials.
      if (placeholders.length) {
        await page.locator("#submitBtn").waitFor();
        await capture("login before credential entry");
      }
      await page.locator("#username").fill(lab.username);
      await page.locator("#password").fill(lab.password);
      // Respect the product's login limits during a long plan: 20 POSTs/minute/IP and
      // 10/minute/account (SEC-01), so at most one submit every 6.5 s.
      await delay(Math.max(0, 6500 - (Date.now() - lastLoginSubmit)));
      lastLoginSubmit = Date.now();
      await page.locator("#submitBtn").click();
    } else if (current.pathname.endsWith("/consent")) {
      await page.waitForFunction(
        () => document.getElementById("csrfToken")?.value,
      );
      await page.getByRole("button", { name: "Aceptar", exact: true }).click();
    } else {
      await delay(300);
    }
  }
  // Only the path: the query carries the official test parameters and state.
  throw new Error(
    "Official module requires manual browser interaction at " +
      new URL(page.url()).pathname,
  );
}
try {
  execFileSync(
    process.platform === "win32" ? "python" : "python3",
    [
      path.join(repositoryRoot, "scripts/prepare_oidc_conformance.py"),
      "check",
      "--source-directory",
      source,
    ],
    { cwd: repositoryRoot, stdio: "pipe" },
  );
  if (
    execFileSync(
      "git",
      ["-C", source, "status", "--porcelain", "--untracked-files=no"],
      { encoding: "utf8" },
    ).trim()
  )
    throw new Error("Official suite tracked sources must be unmodified");
  const mongoPort = process.env.OIDC_OFFICIAL_MONGO_PORT ?? "27028";
  // Loopback locally; the Docker sidecar named by DOCKER_HOST on the self-hosted runners.
  const mongoHost = process.env.OIDC_OFFICIAL_MONGO_HOST ?? "127.0.0.1";
  if (!/^[A-Za-z0-9.-]+$/.test(mongoHost))
    throw new Error("Invalid isolated MongoDB host");
  if (!/^\d{1,5}$/.test(mongoPort) || +mongoPort < 1 || +mongoPort > 65535)
    throw new Error("Invalid isolated MongoDB port");
  api = await request.newContext({ ignoreHTTPSErrors: true, timeout: 10000 });
  const properties = [
    "spring.profiles.active=dev",
    "server.address=127.0.0.1",
    "server.port=" + new URL(lab.suite_base_url).port,
    "server.ssl.enabled=true",
    "server.ssl.key-store=" +
      new URL(
        "file:///" + path.join(directory, "server.p12").replaceAll("\\", "/"),
      ).href,
    "server.ssl.key-store-password=" + lab.keystore_password,
    "server.ssl.key-store-type=PKCS12",
    "spring.mongodb.uri=mongodb://" +
      mongoHost +
      ":" +
      mongoPort +
      "/" +
      lab.alias.replaceAll("-", "_"),
    "fintechlabs.base_url=" + lab.suite_base_url,
    "fintechlabs.base_mtls_url=" + lab.suite_base_url,
    "fintechlabs.startredir=false",
    "logging.level.root=WARN",
    "logging.level.net.openid.conformance=WARN",
  ];
  fs.writeFileSync(
    path.join(directory, "suite.private.properties"),
    properties.join("\n") + "\n",
  );
  const suite = launch(
    [
      "-Xmx1536m",
      "-jar",
      path.join(source, "target/fapi-test-suite.jar"),
      "--spring.config.additional-location=" +
        new URL(
          "file:///" +
            path
              .join(directory, "suite.private.properties")
              .replaceAll("\\", "/"),
        ).href,
    ],
    "suite",
  );
  await ready(lab.suite_base_url + "/api/runner/available", suite);
  const dependencies = fs
    .readFileSync(path.join(root, "target/oidc-lab-classpath.txt"), "utf8")
    .trim();
  const agent = dependencies
    .split(path.delimiter)
    .find((item) => /mockito-core-[^/\\]+\.jar$/.test(item));
  if (!agent) throw new Error("Missing test-only Mockito runtime");
  const op = launch(
    [
      "-javaagent:" + agent,
      "-Xshare:off",
      "-cp",
      [
        path.join(root, "target/test-classes"),
        path.join(root, "target/classes"),
        dependencies,
      ].join(path.delimiter),
      "es.construk.authserver.ConformanceLabServer",
      path.join(directory, "lab.private.json"),
    ],
    "op",
  );
  report.processes = { driver: process.pid, suite: suite.pid, op: op.pid };
  // The HTTP socket opens before the fixture seeds its signing key. Wait for the private marker
  // written after the seed transaction so official discovery cannot observe an empty key registry.
  await waitForSeededLab(op);
  await ready(lab.issuer + "/.well-known/openid-configuration", op);
  const cert = new X509Certificate(
    fs.readFileSync(path.join(directory, "server.crt")),
  );
  const pin = createHash("sha256")
    .update(cert.publicKey.export({ type: "spki", format: "der" }))
    .digest("base64");
  browser = await chromium.launch({
    headless: true,
    args: ["--ignore-certificate-errors-spki-list=" + pin],
  });
  // Config first, then the complete Basic plan returned by the official variant resolver.
  for (const plan of [...profile.plans].reverse()) {
    const created = await call(
      "plan?" +
        new URLSearchParams({
          planName: plan.name,
          variant: JSON.stringify(plan.api_variant),
        }),
      "post",
      config,
    );
    fs.writeFileSync(
      path.join(directory, plan.name + ".private.json"),
      JSON.stringify(created, null, 2),
    );
    const result = {
      name: plan.name,
      id: created.id,
      variant: plan.variant,
      applicable_modules: created.modules.map((m) => ({
        name: m.testModule,
        variant: m.variant,
      })),
      modules: [],
    };
    results.push(result);
    save();
    for (const module of created.modules) {
      if (selected.size && !selected.has(module.testModule)) continue;
      const instance = await call(
        "runner?" +
          new URLSearchParams({
            test: module.testModule,
            plan: created.id,
            variant: JSON.stringify(module.variant ?? {}),
          }),
        "post",
      );
      const item = {
        name: module.testModule,
        id: instance.id,
        variant: module.variant,
      };
      result.modules.push(item);
      save();
      const context = await browser.newContext({ locale: "es-ES" });
      const page = await context.newPage();
      const visited = new Set();
      try {
        // Creation/configuration may already have failed; don't hide its official result.
        let info = await call("info/" + instance.id);
        if (info.status === "CONFIGURED")
          await call("runner/" + instance.id, "post");
        const deadline = Date.now() + 150000;
        while (Date.now() < deadline) {
          info = await call("info/" + instance.id);
          if (["FINISHED", "SKIPPED", "INTERRUPTED"].includes(info.status))
            break;
          const live = await call("runner/" + instance.id);
          const targets =
            live.browser?.urlsWithMethod ??
            (live.browser?.urls ?? []).map((url) => ({ url, method: "GET" }));
          for (const { url, method } of targets) {
            const key = method + " " + url;
            if (visited.has(key)) continue;
            visited.add(key);
            await drive(page, url, item, method);
            await call(
              "runner/browser/" +
                instance.id +
                "/visit?" +
                new URLSearchParams({ url }),
              "post",
            );
          }
          await delay(500);
        }
        info = await call("info/" + instance.id);
        item.status = info.status;
        item.result = info.result;
        if (!["FINISHED", "SKIPPED", "INTERRUPTED"].includes(info.status))
          item.harness_error = "Module timed out";
      } catch (error) {
        item.harness_error = error.message;
      } finally {
        const events = await call("log/" + instance.id);
        fs.writeFileSync(
          path.join(directory, instance.id + ".events.private.json"),
          JSON.stringify(events, null, 2),
        );
        await context.close();
        console.log(
          "Official OIDC: " +
            item.name +
            " " +
            (item.result ?? item.harness_error ?? item.status),
        );
        // Name failed conditions only; their messages and arguments may carry test material.
        if (item.result === "FAILED")
          for (const event of events ?? [])
            if (event.result === "FAILURE")
              console.log("  failed condition: " + event.src);
        save();
      }
    }
  }
  report.official_suite = selected.size ? "partial" : "executed";
  report.completed =
    !selected.size &&
    results.every(
      (p) =>
        p.modules.length === p.applicable_modules.length &&
        p.modules.every(
          (m) => !m.harness_error && ["FINISHED", "SKIPPED"].includes(m.status),
        ),
    );
  report.accepted =
    report.completed &&
    results.every((p) =>
      p.modules.every((m) =>
        ["PASSED", "WARNING", "REVIEW", "SKIPPED"].includes(m.result),
      ),
    );
} catch (error) {
  report.official_suite = "interrupted";
  report.harness_error = error.message;
  console.error("Official OIDC harness error: " + error.message);
} finally {
  report.finished_at = new Date().toISOString();
  save();
  if (browser) await browser.close();
  if (api) await api.dispose();
  for (const child of children.reverse()) {
    child.stdin.end();
    child.kill();
  }
  await Promise.all(
    children.map((child) =>
      child.launchFailed || child.exitCode !== null
        ? undefined
        : new Promise((resolve) => child.once("exit", resolve)),
    ),
  );
  for (const log of logs) log.end();
}
if (!report.accepted) process.exitCode = 1;
