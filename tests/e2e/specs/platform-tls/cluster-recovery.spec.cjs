const { test, expect } = require("@playwright/test");
const { createHash } = require("node:crypto");
const { issuer, flow } = require("../../support/auth-server/oauth.cjs");

test("el nodo disponible conserva la sesión y completa una autorización silenciosa", async ({
  page,
}) => {
  const route = process.env.AUTH_E2E_CLUSTER_ROUTE;
  const headers = route ? { "X-Auth-Cluster-Route": route } : {};
  const sessionCookieFingerprint = async () => {
    const cookie = (await page.context().cookies(issuer)).find(
      (item) => item.name === "JSESSIONID",
    );
    return cookie
      ? createHash("sha256").update(cookie.value).digest("hex").slice(0, 12)
      : "absent";
  };
  const initialSessionCookieFingerprint = await sessionCookieFingerprint();
  const discovery = await page.request.get(
    issuer + "/.well-known/openid-configuration",
    {
      headers,
    },
  );
  expect(discovery.status()).toBe(200);
  const upstreams = (discovery.headers()["x-auth-e2e-upstream"] || "")
    .split(",")
    .map((upstream) => upstream.trim())
    .filter(Boolean);
  expect(upstreams.length).toBeGreaterThan(0);
  if (process.env.AUTH_E2E_EXPECT_UPSTREAM) {
    expect(upstreams.at(-1)).toBe(process.env.AUTH_E2E_EXPECT_UPSTREAM);
  }

  const sessionStateResponse = await page.request.get(
    issuer + "/portal-admin/e2e-session-state",
    { headers },
  );
  expect(sessionStateResponse.status()).toBe(200);
  const sessionState = await sessionStateResponse.json();
  console.log(
    `Shared session state on ${route || "balanced"}: ${JSON.stringify(sessionState)}`,
  );
  expect(sessionState).toEqual({
    sessionPresent: true,
    requestedSessionIdPresent: true,
    sessionRecordPresent: true,
    sessionRecordUnexpired: true,
    authenticated: true,
    principalCurrent: true,
    authenticationEvidencePresent: true,
    opSessionReferencePresent: true,
  });

  const currentFlow = flow({ prompt: "none" });
  await page.setExtraHTTPHeaders(headers);
  const started = Date.now();
  await page.goto(currentFlow.url);
  await expect(page).toHaveURL(/e2e-callback\.html\?code=/);
  const code = new URL(page.url()).searchParams.get("code");
  expect(code).toBeTruthy();
  const tokenResponse = await page.request.post(issuer + "/token", {
    headers,
    form: {
      grant_type: "authorization_code",
      client_id: "browser-spa",
      code,
      redirect_uri: issuer + "/portal-admin/e2e-callback.html",
      code_verifier: currentFlow.verifier,
    },
  });
  expect(tokenResponse.status()).toBe(200);
  const tokens = await tokenResponse.json();
  const userinfo = await page.request.get(issuer + "/userinfo", {
    headers: { ...headers, Authorization: `Bearer ${tokens.access_token}` },
  });
  expect(userinfo.status()).toBe(200);
  console.log(
    `Cluster authorize/token/userinfo latency: ${Date.now() - started} ms; proxy upstreams: ${upstreams.join(", ")}`,
  );
  const currentSessionCookieFingerprint = await sessionCookieFingerprint();
  console.log(
    `Cluster session cookie fingerprint: initial=${initialSessionCookieFingerprint}, ` +
      `current=${currentSessionCookieFingerprint}`,
  );
  if (process.env.AUTH_E2E_STORAGE_STATE) {
    await page
      .context()
      .storageState({ path: process.env.AUTH_E2E_STORAGE_STATE });
  }
});
