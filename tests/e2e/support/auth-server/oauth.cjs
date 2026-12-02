const { expect } = require("@playwright/test");
const { randomBytes, createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const origin =
  process.env.AUTH_E2E_ORIGIN ||
  `${process.env.AUTH_E2E_PASSKEYS === "true" ? "https://localhost" : "http://127.0.0.1"}:${process.env.AUTH_E2E_PORT || 18881}`;
const issuer = `${origin}${process.env.AUTH_E2E_CONTEXT || "/auth-server"}`;
const callback = issuer + "/portal-admin/e2e-callback.html";
const password = "BrowserE2e!2026";
const serverE2eTarget = path.resolve(
  __dirname,
  "../../../../apps/auth-server/target/e2e",
);
function identities() {
  return JSON.parse(
    fs.readFileSync(path.join(serverE2eTarget, "fixture.json"), "utf8"),
  );
}
function flow(extra = {}) {
  const verifier = randomBytes(32).toString("base64url");
  const state = randomBytes(16).toString("hex");
  const query = new URLSearchParams({
    response_type: "code",
    client_id: "browser-spa",
    redirect_uri: callback,
    scope: "openid profile email offline_access",
    state,
    nonce: randomBytes(16).toString("hex"),
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
    prompt: "consent",
    ...extra,
  });
  return {
    verifier,
    state,
    scope: query.get("scope"),
    url: issuer + "/authorize?" + query,
  };
}
// Browser cases share one loopback origin. Pace normal logins without changing production limits.
// Reserve room for explicit invalid-login/CSRF probes made outside this helper.
const loginTimes = [];
async function loginBudget() {
  for (;;) {
    const now = performance.now();
    while (loginTimes.length && now - loginTimes[0] >= 60050)
      loginTimes.shift();
    if (loginTimes.length < 12) {
      loginTimes.push(now);
      return;
    }
    await new Promise((resolve) =>
      setTimeout(resolve, Math.max(1, 60050 - (now - loginTimes[0]))),
    );
  }
}

async function login(
  page,
  name,
  currentPassword = password,
  currentFlow = flow(),
) {
  await loginBudget();
  await page.goto(currentFlow.url);
  await expect(page).toHaveURL(/\/login\.html/);
  // After a first sign-in the page offers the accounts of this browser: use the form instead.
  const form = page.locator("#username");
  const other = page.locator("#otherAccount");
  await expect(form.or(other).filter({ visible: true }).first()).toBeVisible();
  if (await other.isVisible()) await other.click();
  await form.fill(name);
  await page.locator("#password").fill(currentPassword);
  await page.locator("#submitBtn").click();
  return currentFlow;
}
async function accept(page, currentFlow) {
  await expect(page).toHaveURL(/\/consent(?:\.html)?(?:\?|$)/);
  for (const scope of currentFlow.scope
    .split(" ")
    .filter((s) => ["profile", "email", "offline_access"].includes(s)))
    await expect(page.locator("#scopes")).toContainText(scope);
  await page.getByRole("button", { name: "Aceptar", exact: true }).click();
  await expect(page).toHaveURL(/\/e2e-callback\.html\?code=/);
  const returned = new URL(page.url());
  expect(returned.searchParams.get("state")).toBe(currentFlow.state);
  return returned.searchParams.get("code");
}
async function exchange(request, code, verifier, clientId = "browser-spa") {
  return request.post(issuer + "/token", {
    form: {
      grant_type: "authorization_code",
      client_id: clientId,
      code,
      redirect_uri: callback,
      code_verifier: verifier,
    },
  });
}
async function signedIn(page, name) {
  const currentFlow = await login(page, name);
  const code = await accept(page, currentFlow);
  const response = await exchange(page.request, code, currentFlow.verifier);
  expect(response.status()).toBe(200);
  return response.json();
}
function bearer(token) {
  return { Authorization: "Bearer " + token };
}

module.exports = {
  password,
  issuer,
  callback,
  identities,
  flow,
  login,
  accept,
  exchange,
  signedIn,
  bearer,
};
