// Separate OP JVM, Python/Authlib RP, Node/oauth4webapi API and browser driver.
import { spawn, fork } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import readline from "node:readline";
import { chromium } from "@playwright/test";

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
const python = path.resolve(process.argv[3]);
const lab = JSON.parse(
  fs.readFileSync(path.join(directory, "lab.private.json"), "utf8"),
);
const contract = JSON.parse(
  fs.readFileSync(
    path.join(repositoryRoot, "config/oidc/interop-cases.json"),
    "utf8",
  ),
);
const resultPath = path.join(directory, "interop-results.json");
fs.rmSync(resultPath, { force: true });
const children = [];
const logs = [];
let browser;
let activeCase = "startup";
let activeStep = "startup";
const cases = [];
const identifiers = {};
let lastCallback;
let callbackStatus;
let rejectionType;
let sequence = 0;
const pending = new Map();
function ensure(value) {
  if (!value) throw new Error("Acceptance assertion failed");
}
async function check(id, fn) {
  activeCase = id;
  activeStep = id;
  rejectionType = undefined;
  await fn();
  cases.push({
    id,
    passed: true,
    ...(rejectionType ? { rejection_type: rejectionType } : {}),
  });
  console.log(
    "OIDC interop " + lab.access_token_format + ": " + id + " passed",
  );
}
function messages(child, prefix = "") {
  const ready = new Promise((resolve, reject) => {
    const timeout = setTimeout(
      () => reject(new Error("Process startup timed out")),
      90000,
    );
    child.once("error", () => {
      clearTimeout(timeout);
      reject(new Error("Process could not start"));
    });
    child.once("exit", () => {
      clearTimeout(timeout);
      reject(new Error("Process exited during startup"));
    });
    readline.createInterface({ input: child.stdout }).on("line", (line) => {
      if (line.startsWith("OIDC_CONFORMANCE_LAB_READY")) {
        clearTimeout(timeout);
        resolve({ processId: child.pid });
      } else if (
        (prefix && line.startsWith(prefix)) ||
        (!prefix && line.startsWith("{"))
      ) {
        let data;
        try {
          data = JSON.parse(prefix ? line.slice(prefix.length) : line);
        } catch {
          return;
        }
        if (data.ready) {
          clearTimeout(timeout);
          resolve(data);
        }
        const callback = pending.get(data.id);
        if (callback) {
          pending.delete(data.id);
          callback(data);
        }
      }
    });
  });
  return {
    ready,
    call: (operation, data = {}) =>
      new Promise((resolve, reject) => {
        const id = ++sequence;
        const timeout = setTimeout(() => {
          pending.delete(id);
          reject(new Error("Parent IPC timed out"));
        }, 15000);
        pending.set(id, (reply) => {
          clearTimeout(timeout);
          resolve(reply);
        });
        child.stdin.write(JSON.stringify({ id, operation, ...data }) + "\n");
      }),
  };
}
function launch(executable, args, name) {
  const child = spawn(executable, args, {
    cwd: root,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
    env: process.env,
  });
  children.push(child);
  const log = fs.createWriteStream(path.join(directory, name + ".private.log"));
  logs.push(log);
  child.stderr.pipe(log);
  // Python stdout carries private IPC credentials; never log or forward it.
  if (name === "op") child.stdout.pipe(log);
  return child;
}
async function consumerControl(child, settings = {}) {
  const id = ++sequence;
  const reply = new Promise((resolve, reject) => {
    const timeout = setTimeout(
      () => reject(new Error("API IPC timed out")),
      10000,
    );
    const onMessage = (message) => {
      if (message.id === id) {
        clearTimeout(timeout);
        child.off("message", onMessage);
        resolve(message);
      }
    };
    child.on("message", onMessage);
  });
  child.send({ operation: "configure", id, ...settings });
  return reply;
}
async function json(response) {
  return response.json();
}
async function verifyRejection(response) {
  ensure(response.status() === 400);
  const body = await response.json();
  ensure(body.error === "invalid_oidc_response");
  rejectionType = body.error_type;
  if (contract.required_rejections[activeCase])
    ensure(rejectionType === contract.required_rejections[activeCase]);
}
async function me(page) {
  return json(await page.request.get(lab.suite_base_url + "/me"));
}
async function post(page, route) {
  const user = await me(page);
  return page.request.post(lab.suite_base_url + route, {
    headers: { Origin: lab.suite_base_url, "X-RP-CSRF": user.csrf ?? "" },
  });
}
async function credentials(page, rp) {
  const sid = (await page.context().cookies(lab.suite_base_url)).find(
    (c) => c.name === "RP_SESSION",
  )?.value;
  const answer = await rp.call("tokens", { session: sid });
  ensure(!answer.error && answer.result?.access_token);
  return answer.result;
}
async function login(
  page,
  {
    client = 0,
    minimal = false,
    change,
    outsider = false,
    reject = false,
  } = {},
) {
  activeStep = "RP authorization transaction";
  const response = await page.request.get(
    lab.suite_base_url +
      "/login?client=" +
      client +
      (minimal ? "&minimal=1" : ""),
    { maxRedirects: 0 },
  );
  // A broken setup must not make a negative protocol test pass accidentally.
  ensure(response.status() === 302);
  const target = new URL(response.headers().location);
  if (change) change(target);
  activeStep = "OP login and consent";
  callbackStatus = undefined;
  await page.goto(target.href);
  if (new URL(page.url()).pathname.endsWith("/login.html")) {
    await page
      .locator("#username")
      .fill(outsider ? lab.interop.outsider_username : lab.username);
    await page
      .locator("#password")
      .fill(outsider ? lab.interop.outsider_password : lab.password);
    await page.locator("#submitBtn").click();
  }
  await page.waitForURL(
    (url) =>
      url.origin === lab.suite_base_url || url.pathname.endsWith("/consent"),
  );
  if (new URL(page.url()).pathname.endsWith("/consent")) {
    await page.locator("#csrfToken").waitFor({ state: "attached" });
    await page.waitForFunction(
      () => document.getElementById("csrfToken")?.value,
    );
    await page.getByRole("button", { name: "Aceptar", exact: true }).click();
  }
  activeStep = "RP callback validation";
  await page.waitForURL((url) => url.origin === lab.suite_base_url);
  const user = await me(page);
  ensure(user.authenticated === !reject);
  if (reject) {
    activeStep = "negative callback status " + callbackStatus;
    ensure(
      new URL(page.url()).pathname === new URL(lab.callback).pathname &&
        callbackStatus === 400,
    );
    const body = JSON.parse(await page.locator("body").innerText());
    ensure(
      body.error === "invalid_oidc_response" &&
        typeof body.error_type === "string",
    );
    rejectionType = body.error_type;
    activeStep = "negative callback type " + rejectionType;
    if (contract.required_rejections[activeCase])
      ensure(rejectionType === contract.required_rejections[activeCase]);
  }
  return user;
}
function claims(raw) {
  return JSON.parse(Buffer.from(raw.split(".")[1], "base64url"));
}
function kid(raw) {
  return JSON.parse(Buffer.from(raw.split(".")[0], "base64url")).kid;
}
async function closeOpWithoutRpRedirect(page) {
  activeStep = "OP logout confirmation";
  await page.goto(
    lab.issuer +
      "/logout?client_id=" +
      encodeURIComponent(lab.clients[0].client_id),
  );
  const form = await page.locator("form").evaluate((element) => ({
    action: element.action,
    values: Object.fromEntries(new FormData(element)),
  }));
  activeStep = "OP logout POST without redirect";
  const response = await page.request.post(form.action, {
    form: form.values,
    maxRedirects: 0,
  });
  ensure(response.status() === 303);
  ensure(
    new URL(response.headers().location, lab.issuer).pathname ===
      new URL(lab.issuer + "/logged-out.html").pathname,
  );
}

try {
  const dependencies = fs
    .readFileSync(path.join(root, "target/oidc-lab-classpath.txt"), "utf8")
    .trim();
  const agent = dependencies
    .split(path.delimiter)
    .find((item) => /mockito-core-[^/\\]+\.jar$/.test(item));
  ensure(agent);
  const classpath = [
    path.join(root, "target/test-classes"),
    path.join(root, "target/classes"),
    dependencies,
  ].join(path.delimiter);
  const opChild = launch(
    javaExecutable,
    [
      "-javaagent:" + agent,
      "-Xshare:off",
      "-cp",
      classpath,
      "es.construk.authserver.ConformanceLabServer",
      path.join(directory, "lab.private.json"),
    ],
    "op",
  );
  const op = messages(opChild, "OP_CONTROL ");
  identifiers.op = (await op.ready).processId;
  const rpChild = launch(
    python,
    [path.join(root, "e2e/rp/server.py"), directory],
    "rp",
  );
  const rp = messages(rpChild);
  identifiers.rp = (await rp.ready).processId;
  const apiChild = fork(
    path.join(root, "e2e/consumer/resource-server.mjs"),
    [],
    {
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe", "ipc"],
      env: {
        ...process.env,
        AUTH_CONSUMER_FIXTURE: JSON.stringify({
          issuer: lab.issuer,
          secret: lab.clients[0].client_secret,
          clientId: lab.clients[0].client_id,
          audience: "urn:construk:oidc-lab",
          requiredRole: "ROLE_OIDC_LAB_reader",
        }),
      },
    },
  );
  children.push(apiChild);
  const api = await new Promise((resolve, reject) => {
    const timeout = setTimeout(
      () => reject(new Error("API startup timed out")),
      15000,
    );
    apiChild.once("error", () => {
      clearTimeout(timeout);
      reject(new Error("API could not start"));
    });
    apiChild.once("message", (data) => {
      clearTimeout(timeout);
      resolve(data);
    });
    apiChild.once("exit", () => {
      clearTimeout(timeout);
      reject(new Error("API exited"));
    });
  });
  identifiers.api = api.processId;
  identifiers.driver = process.pid;
  ensure(new Set(Object.values(identifiers)).size === 4);
  await rp.call("resource", { origin: api.origin });
  const certificate = new X509Certificate(
    fs.readFileSync(path.join(directory, "server.crt")),
  );
  const spki = createHash("sha256")
    .update(certificate.publicKey.export({ type: "spki", format: "der" }))
    .digest("base64");
  browser = await chromium.launch({
    args: ["--ignore-certificate-errors-spki-list=" + spki],
  });
  const context = await browser.newContext({ locale: "es-ES" });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (
      url.origin + url.pathname === lab.callback &&
      url.searchParams.has("code")
    )
      lastCallback = url.href;
  });
  page.on("response", (response) => {
    const url = new URL(response.url());
    if (url.origin + url.pathname === lab.callback)
      callbackStatus = response.status();
  });
  const resource = async (token, mode = "online") =>
    fetch(api.origin + "/" + mode, {
      headers: { Authorization: "Bearer " + token },
      signal: AbortSignal.timeout(10000),
    });
  await check("independent-login", async () => {
    await login(page);
  });
  let original = await credentials(page, rp);
  await check("key-rotation-refetch-and-overlap", async () => {
    const before = (await rp.call("stats")).result.counts[0].jwks;
    const rotation = await op.call("rotate");
    ensure(rotation.kid !== kid(original.id_token));
    ensure((await post(page, "/refresh")).status() === 200);
    const rotated = await credentials(page, rp);
    ensure(kid(rotated.id_token) === rotation.kid);
    ensure((await rp.call("stats")).result.counts[0].jwks > before);
    const old = await rp.call("validate", {
      token: original,
      nonce: claims(original.id_token).nonce,
    });
    ensure(!old.error);
    ensure((await resource(rotated.access_token)).status === 200);
    if (lab.access_token_format === "JWT")
      ensure((await resource(rotated.access_token, "local")).status === 200);
  });
  const retiredKid = kid(original.id_token);
  await check("key-retirement-with-fresh-jwks", async () => {
    // The fixture keeps its normal 120-second token lifetime; allow the additional 60-second
    // clock-skew window and a CI scheduling margin before retiring the key.
    activeStep = "wait for the configured key-retirement window";
    await new Promise((resolve) => setTimeout(resolve, 185000));
    activeStep = "retire the old signing key after its token-retention window";
    const retirement = await op.call("retire", { kid: retiredKid });
    ensure(retirement.kid === retiredKid);
    activeStep = "fetch JWKS after retiring the old key";
    const refreshed = await rp.call("refresh_keys");
    ensure(!refreshed.error && !refreshed.result.kids.includes(retiredKid));
    activeStep = "reject the retired key after refreshing JWKS";
    ensure(
      (
        await rp.call("validate", {
          token: original,
          nonce: claims(original.id_token).nonce,
        })
      ).error,
    );
    activeStep = "accept the current key after refreshing JWKS";
    ensure((await post(page, "/refresh")).status() === 200);
    const current = await credentials(page, rp);
    ensure(kid(current.id_token) !== retiredKid);
    ensure(!(await rp.call("validate", { token: current })).error);
  });
  ensure((await post(page, "/refresh")).status() === 200);
  original = await credentials(page, rp);
  await check("callback-replay-rejection", async () => {
    ensure(lastCallback);
    const count = (await rp.call("stats")).result.counts[0].token;
    ensure((await page.request.get(lastCallback)).status() === 400);
    ensure((await rp.call("stats")).result.counts[0].token === count);
  });
  await check("rp-cookie-and-token-custody", async () => {
    const cookie = (await context.cookies(lab.suite_base_url)).find(
      (c) => c.name === "RP_SESSION",
    );
    ensure(cookie.secure && cookie.httpOnly);
    const body = JSON.stringify(await me(page));
    ensure(
      !body.includes(original.access_token) &&
        !body.includes(original.refresh_token),
    );
    ensure(
      (await page.request.get(lab.suite_base_url + "/tokens")).status() === 404,
    );
  });
  await check("userinfo-and-api-permissions", async () => {
    ensure((await post(page, "/api/online")).status() === 200);
    ensure((await resource(original.id_token)).status === 401);
  });
  await check("rp-csrf", async () => {
    ensure(
      (await page.request.post(lab.suite_base_url + "/refresh")).status() ===
        403,
    );
  });
  await check("refresh-and-subject-continuity", async () => {
    const before = await me(page);
    ensure((await post(page, "/refresh")).status() === 200);
    const renewed = await credentials(page, rp);
    ensure(
      renewed.refresh_token !== original.refresh_token &&
        renewed.access_token !== original.access_token,
    );
    ensure((await me(page)).sub === before.sub);
    original = renewed;
  });
  await check("api-local-format-contract", async () => {
    ensure(
      (await resource(original.access_token, "local")).status ===
        (lab.access_token_format === "JWT" ? 200 : 401),
    );
  });
  await check("api-tampered-token-rejection", async () => {
    let tampered;
    if (lab.access_token_format === "JWT") {
      const parts = original.access_token.split(".");
      parts[2] = (parts[2][0] === "A" ? "B" : "A") + parts[2].slice(1);
      tampered = parts.join(".");
    } else
      tampered =
        (original.access_token[0] === "A" ? "B" : "A") +
        original.access_token.slice(1);
    ensure((await resource(tampered)).status === 401);
    ensure((await resource(tampered, "local")).status === 401);
  });
  await check("api-issuer-audience-expiry", async () => {
    await consumerControl(apiChild, { issuer: "https://wrong.example.test" });
    ensure((await resource(original.access_token)).status === 401);
    if (lab.access_token_format === "JWT")
      ensure((await resource(original.access_token, "local")).status === 401);
    await consumerControl(apiChild, { audience: "another-api" });
    ensure((await resource(original.access_token)).status === 401);
    if (lab.access_token_format === "JWT")
      ensure((await resource(original.access_token, "local")).status === 401);
    await consumerControl(apiChild, { clock: Date.now() + 200000 });
    ensure((await resource(original.access_token)).status === 401);
    if (lab.access_token_format === "JWT")
      ensure((await resource(original.access_token, "local")).status === 401);
    await consumerControl(apiChild);
    ensure((await resource(original.access_token)).status === 200);
  });
  await check("network-fail-closed", async () => {
    await rp.call("fault", { mode: "network" });
    ensure((await post(page, "/refresh")).status() === 503);
    await rp.call("fault", { mode: "none" });
    await consumerControl(apiChild, { offline: true });
    ensure((await resource(original.access_token)).status === 503);
    await consumerControl(apiChild);
  });
  for (const client of [2, 3]) {
    await check(
      client === 2 ? "rp-secret-post" : "rp-public-s256",
      async () => {
        await login(page, { client });
      },
    );
  }
  await login(page);
  await check("callback-state-mismatch", async () => {
    await login(page, {
      change: (url) => url.searchParams.set("state", "wrong-state"),
      reject: true,
    });
  });
  await check("callback-nonce-mismatch", async () => {
    await login(page, {
      change: (url) => url.searchParams.set("nonce", "wrong-nonce"),
      reject: true,
    });
  });
  for (const mode of [
    "issuer",
    "audience",
    "signature",
    "expired",
    "subject",
    "userinfo_subject",
  ]) {
    await check("reject-" + mode, async () => {
      await rp.call("fault", { mode });
      await login(page, { reject: true });
      await rp.call("fault", { mode: "none" });
    });
  }
  await check("reject-discovery-issuer", async () => {
    await rp.call("fault", { mode: "discovery_issuer" });
    await verifyRejection(
      await page.request.get(lab.suite_base_url + "/login", {
        maxRedirects: 0,
      }),
    );
    await rp.call("fault", { mode: "none" });
  });
  await check("reject-refresh-subject-change", async () => {
    await login(page);
    await rp.call("fault", { mode: "refresh_subject" });
    await verifyRejection(await post(page, "/refresh"));
    ensure(!(await me(page)).authenticated);
    await rp.call("fault", { mode: "none" });
  });
  await check("api-scope-rejection", async () => {
    await login(page, { minimal: true });
    ensure((await post(page, "/api/online")).status() === 403);
  });
  const outsiderContext = await browser.newContext({ locale: "es-ES" });
  const outsider = await outsiderContext.newPage();
  outsider.setDefaultTimeout(10000);
  await check("api-role-rejection", async () => {
    await login(outsider, { outsider: true });
    ensure((await post(outsider, "/api/online")).status() === 403);
  });
  await outsiderContext.close();
  await login(page);
  const beforeLogout = await credentials(page, rp);
  await check("logout-state-rejection", async () => {
    const response = await page.request.get(
      lab.suite_base_url + "/signed-out?state=wrong",
    );
    await verifyRejection(response);
    ensure((await me(page)).authenticated);
  });
  await check("rp-initiated-logout-and-offline-grant-contract", async () => {
    await page.goto(lab.suite_base_url + "/begin-logout");
    await page
      .getByRole("button", { name: "Cerrar sesión", exact: true })
      .click();
    await page.waitForURL(
      (url) =>
        url.origin === lab.suite_base_url && url.pathname === "/signed-out",
    );
    ensure(!(await me(page)).authenticated);
    // Normal SSO logout preserves previously consented offline grants (ADR 0003/0006).
    ensure((await resource(beforeLogout.access_token)).status === 200);
  });
  await check("logout-prevents-silent-sso", async () => {
    await login(page, {
      change: (url) => url.searchParams.set("prompt", "none"),
      reject: true,
    });
  });
  let offlineRenewed;
  const refreshAfterLogout = (token) =>
    fetch(lab.issuer + "/token", {
      method: "POST",
      redirect: "manual",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization:
          "Basic " +
          Buffer.from(
            lab.clients[0].client_id + ":" + lab.clients[0].client_secret,
          ).toString("base64"),
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: token,
      }),
      signal: AbortSignal.timeout(10000),
    });
  await check("logout-offline-refresh-survives", async () => {
    const response = await refreshAfterLogout(beforeLogout.refresh_token);
    ensure(response.status === 200);
    offlineRenewed = await response.json();
    ensure(
      offlineRenewed.refresh_token &&
        offlineRenewed.refresh_token !== beforeLogout.refresh_token,
    );
  });
  await check("protocol-revocation-invalidates-renewal", async () => {
    const revoke = await fetch(lab.issuer + "/revoke", {
      method: "POST",
      redirect: "manual",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization:
          "Basic " +
          Buffer.from(
            lab.clients[0].client_id + ":" + lab.clients[0].client_secret,
          ).toString("base64"),
      },
      body: new URLSearchParams({
        token: offlineRenewed.refresh_token,
        token_type_hint: "refresh_token",
      }),
      signal: AbortSignal.timeout(10000),
    });
    ensure(revoke.status === 200);
    ensure((await resource(offlineRenewed.access_token)).status === 401);
    const response = await refreshAfterLogout(offlineRenewed.refresh_token);
    ensure(
      response.status === 400 &&
        (await response.json()).error === "invalid_grant",
    );
  });
  await check("backchannel-logout-terminates-rp-session", async () => {
    await login(page);
    const identity = claims((await credentials(page, rp)).id_token);
    ensure(typeof identity.sid === "string" && identity.sid.length > 0);
    const otherContext = await browser.newContext({ locale: "es-ES" });
    const otherPage = await otherContext.newPage();
    await login(otherPage);
    const otherIdentity = claims((await credentials(otherPage, rp)).id_token);
    ensure(
      otherIdentity.sub === identity.sub && otherIdentity.sid !== identity.sid,
    );
    // OP logout directly: leave RP browser state in place to observe the server notification.
    await closeOpWithoutRpRedirect(page);
    activeStep = "RP session termination by real backchannel delivery";
    for (
      let attempt = 0;
      attempt < 50 && (await me(page)).authenticated;
      attempt++
    )
      await new Promise((resolve) => setTimeout(resolve, 100));
    const first = await me(page);
    const second = await me(otherPage);
    const report = (await rp.call("stats")).result;
    const stats = report.backchannel;
    const detail = JSON.stringify({
      firstAuthenticated: first.authenticated,
      otherAuthenticated: second.authenticated,
      stats,
      rejections: report.rejections,
    });
    // Only booleans and counters: safe to print when the case is about to fail.
    if (first.authenticated || !second.authenticated) console.error(detail);
    ensure(!first.authenticated);
    ensure(second.authenticated);
    await otherContext.close();
    ensure(stats.received > 0 && stats.terminated > 0);
  });
  await check("backchannel-recovers-from-rp-outage", async () => {
    await login(page);
    const before = (await rp.call("stats")).result.backchannel.terminated;
    await rp.call("logout_unavailable", { count: 1 });
    await closeOpWithoutRpRedirect(page);
    activeStep = "RP session termination after HTTP 503 and retry";
    for (
      let attempt = 0;
      attempt < 80 && (await me(page)).authenticated;
      attempt++
    )
      await new Promise((resolve) => setTimeout(resolve, 100));
    ensure(!(await me(page)).authenticated);
    ensure((await rp.call("stats")).result.backchannel.terminated > before);
    ensure((await rp.call("stats")).result.backchannel.unavailable > 0);
  });
  await check("backchannel-duplicate-is-idempotent", async () => {
    const tokens = (await rp.call("logout_tokens")).result;
    ensure(tokens.length > 0);
    const token = tokens.at(-1);
    const target =
      lab.suite_base_url +
      "/backchannel-logout/" +
      [claims(token).aud].flat()[0];
    const response = await fetch(target, {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: token }),
      signal: AbortSignal.timeout(10000),
    });
    ensure(response.status === 200);
    ensure((await rp.call("stats")).result.backchannel.duplicates > 0);
  });
  await check("backchannel-rejects-id-token-substitution", async () => {
    await login(page);
    const token = (await credentials(page, rp)).id_token;
    const response = await fetch(
      lab.suite_base_url + "/backchannel-logout/" + lab.clients[0].client_id,
      {
        method: "POST",
        redirect: "manual",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ logout_token: token }),
        signal: AbortSignal.timeout(10000),
      },
    );
    ensure(
      response.status === 400 &&
        (await response.json()).error === "invalid_request",
    );
    ensure((await me(page)).authenticated);
  });
  await context.close();
  fs.writeFileSync(
    resultPath,
    JSON.stringify(
      {
        status: "passed",
        official_suite: "not_run",
        format: lab.access_token_format,
        validators: ["Authlib@1.9.1/joserfc@1.8.0", "oauth4webapi@3.8.8"],
        processes: identifiers,
        cases,
        rp_observations: (await rp.call("stats")).result,
      },
      null,
      2,
    ) + "\n",
  );
} catch (error) {
  fs.writeFileSync(
    path.join(directory, "driver-error.private.log"),
    String(error?.stack ?? error),
  );
  cases.push({ id: activeCase, passed: false });
  fs.writeFileSync(
    resultPath,
    JSON.stringify(
      {
        status: "failed",
        official_suite: "not_run",
        format: lab.access_token_format,
        processes: identifiers,
        cases,
        step: activeStep,
        error_type: error?.name,
        observed_rejection_type: rejectionType,
        callback_status: callbackStatus,
      },
      null,
      2,
    ) + "\n",
  );
  console.error(
    "OIDC interop failed: " +
      activeCase +
      " / " +
      activeStep +
      " / " +
      error?.name,
  );
  process.exitCode = 1;
} finally {
  await browser?.close();
  for (const child of children.reverse()) {
    if (child.exitCode === null) {
      child.kill();
      await new Promise((resolve) => {
        const timeout = setTimeout(resolve, 10000);
        child.once("exit", () => {
          clearTimeout(timeout);
          resolve();
        });
      });
    }
  }
  for (const log of logs) log.end();
}
