const { test, expect } = require("@playwright/test");
const fs = require("node:fs");
const path = require("node:path");
const {
  password,
  issuer,
  flow,
  login,
  accept,
  identities,
  bearer,
} = require("../../support/auth-server/oauth.cjs");

function route(node) {
  return { "X-Auth-Cluster-Route": node };
}

async function exchange(request, currentFlow, code, selectedRoute) {
  return request.post(issuer + "/token", {
    headers: route(selectedRoute),
    form: {
      grant_type: "authorization_code",
      client_id: "browser-spa",
      code,
      redirect_uri: issuer + "/portal-admin/e2e-callback.html",
      code_verifier: currentFlow.verifier,
    },
  });
}

test("sesión, consumo único, revocación, logout y límites cruzan los dos nodos", async ({
  page,
}) => {
  const routes = new Set();
  page.on("response", async (response) => {
    if (response.url().startsWith(issuer)) {
      const value = (await response.allHeaders())["x-auth-e2e-route"];
      if (value) routes.add(value);
    }
  });

  await page.setExtraHTTPHeaders(route("node-a"));
  const locationPath = (location) => {
    if (!location) return "none";
    try {
      return new URL(location, issuer).pathname;
    } catch {
      return "invalid";
    }
  };
  const currentFlow = flow();
  await page.goto(currentFlow.url);
  await expect(page).toHaveURL(/\/login\.html/);
  const transactionId = new URL(page.url()).searchParams.get("transaction_id");
  expect(transactionId).toMatch(/^[0-9a-f-]{36}$/i);
  const csrfToken = await page.locator("#csrfToken").inputValue();
  expect(csrfToken).not.toBe("");
  const loginResponse = await page.request.post(issuer + "/login", {
    headers: route("node-a"),
    form: {
      username: "alice",
      password,
      _csrf: csrfToken,
      transaction_id: transactionId,
    },
    maxRedirects: 0,
  });
  const loginHeaders = loginResponse.headers();
  const loginLocation = loginHeaders.location;
  expect(
    loginResponse.status(),
    `login response route=${loginHeaders["x-auth-e2e-route"] || "none"} ` +
      `upstream=${loginHeaders["x-auth-e2e-upstream"] || "none"} ` +
      `upstreamStatus=${loginHeaders["x-auth-e2e-upstream-status"] || "none"} ` +
      `upstreamTime=${loginHeaders["x-auth-e2e-upstream-time"] || "none"} ` +
      `location=${locationPath(loginLocation)}`,
  ).toBe(302);
  expect(loginHeaders["x-auth-e2e-route"]).toBe("node-a");
  // The login handler returns to /authorize with the validated transaction id;
  // that request then resolves to consent (or the next required interaction).
  expect(locationPath(loginLocation)).toMatch(/\/authorize$/);
  expect(new URL(loginLocation, issuer).origin).toBe(new URL(issuer).origin);
  await page.goto(new URL(loginLocation, issuer).toString());
  await expect(page).toHaveURL(/\/consent(?:\.html)?(?:\?|$)/);

  await page.setExtraHTTPHeaders(route("node-b"));
  const code = await accept(page, currentFlow);
  const responses = await Promise.all([
    exchange(page.request, currentFlow, code, "node-a"),
    exchange(page.request, currentFlow, code, "node-b"),
  ]);
  expect(responses.map((response) => response.status()).sort()).toEqual([
    200, 400,
  ]);
  const issued = await responses
    .find((response) => response.status() === 200)
    .json();

  // Replaying the consumed code revokes the winning grant by design. Verify that
  // security behavior separately from active-token and explicit-revocation checks.
  const replayedGrant = await page.request.get(issuer + "/userinfo", {
    headers: { ...bearer(issued.access_token), ...route("node-a") },
  });
  expect(replayedGrant.status()).toBe(401);

  await page.setExtraHTTPHeaders(route("node-a"));
  const mfaFlow = await login(
    page,
    "mfa",
    password,
    flow({ prompt: "login consent" }),
  );
  await expect(page).toHaveURL(/\/mfa(?:\.html)?(?:\?|$)/);
  // mfa.html starts with a placeholder cell; wait for /mfa/status to render the
  // challenge before reading its randomly selected coordinate.
  await expect(page.locator("#msg-card")).toBeVisible();
  const cell = await page.locator("#cell").innerText();
  const coordinate = identities().mfa.cells[cell];
  expect(coordinate).toBeTruthy();
  await page.setExtraHTTPHeaders(route("node-b"));
  await page.locator("#code").fill(coordinate);
  await page.getByRole("button", { name: "Confirmar", exact: true }).click();
  const mfaCode = await accept(page, mfaFlow);
  const mfaTokens = await exchange(page.request, mfaFlow, mfaCode, "node-a");
  expect(mfaTokens.status()).toBe(200);
  const mfaBody = await mfaTokens.json();
  const mfaClaims = JSON.parse(
    Buffer.from(mfaBody.id_token.split(".")[1], "base64url").toString("utf8"),
  );
  expect(mfaClaims.amr).toEqual([
    "pwd",
    "mfa",
    "urn:construk:amr:coordinate_card",
  ]);

  const activeMfaGrant = await page.request.get(issuer + "/userinfo", {
    headers: { ...bearer(mfaBody.access_token), ...route("node-b") },
  });
  expect(activeMfaGrant.status()).toBe(200);
  expect((await activeMfaGrant.json()).sub).toBe(mfaClaims.sub);

  const revocationStarted = Date.now();
  const revoked = await page.request.post(issuer + "/revoke", {
    headers: route("node-b"),
    form: {
      client_id: "browser-spa",
      token: mfaBody.access_token,
      token_type_hint: "access_token",
    },
  });
  expect(revoked.status()).toBe(200);
  const afterRevocation = await page.request.get(issuer + "/userinfo", {
    headers: { ...bearer(mfaBody.access_token), ...route("node-a") },
  });
  const revocationVisibilityMs = Date.now() - revocationStarted;
  expect(afterRevocation.status()).toBe(401);
  console.log(
    `Cross-node access-token revocation visibility: ${revocationVisibilityMs} ms`,
  );
  expect(revocationVisibilityMs).toBeLessThanOrEqual(1000);

  const logout = new URLSearchParams({
    client_id: "browser-spa",
    post_logout_redirect_uri: issuer + "/portal-admin/logged-out.html",
    state: "cluster-logout",
  });
  await page.setExtraHTTPHeaders(route("node-a"));
  await page.goto(issuer + "/logout?" + logout);
  await page
    .getByRole("button", { name: "Cerrar sesión", exact: true })
    .click();
  await page.setExtraHTTPHeaders(route("node-b"));
  await page.goto(flow({ prompt: "none" }).url);
  await expect(page).toHaveURL(/e2e-callback\.html\?error=login_required/);

  // Create the retained browser session on node A so the failover harness can
  // verify that both the survivor and the recovered origin read the same row.
  await page.setExtraHTTPHeaders(route("node-a"));
  const retainedFlow = await login(
    page,
    "bob",
    password,
    flow({ prompt: "login consent" }),
  );
  await page.setExtraHTTPHeaders(route("node-b"));
  const retainedCode = await accept(page, retainedFlow);
  const retained = await exchange(
    page.request,
    retainedFlow,
    retainedCode,
    "node-b",
  );
  expect(retained.status()).toBe(200);
  await page.context().storageState({
    path: path.resolve(
      __dirname,
      "../../../../apps/auth-server/target/e2e/cluster-session.json",
    ),
  });

  await page.setExtraHTTPHeaders(route("node-a"));
  await page.goto(issuer + "/login.html");
  const csrfCookie = (await page.context().cookies(issuer)).find(
    (cookie) => cookie.name === "XSRF-TOKEN",
  );
  expect(csrfCookie).toBeTruthy();
  const statuses = [];
  for (let i = 0; i < 11; i++) {
    const response = await page.request.post(issuer + "/login", {
      headers: {
        ...route(i % 2 === 0 ? "node-a" : "node-b"),
        "X-XSRF-TOKEN": csrfCookie.value,
      },
      form: { username: "cluster-rate-account", password: "invalid" },
    });
    statuses.push(response.status());
  }
  expect(statuses.slice(0, 10).every((status) => status !== 429)).toBe(true);
  expect(statuses[10]).toBe(429);
  expect(routes).toContain("node-a");
  expect(routes).toContain("node-b");
});
