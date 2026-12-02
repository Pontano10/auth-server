const { test, expect } = require("@playwright/test");
const {
  password,
  issuer,
  identities,
  flow,
  login,
  accept,
  exchange,
  signedIn,
  bearer,
} = require("../../support/auth-server/oauth.cjs");

test("login, consentimiento, PKCE, claims y logout confirmado en navegador", async ({
  page,
}) => {
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const tokens = await signedIn(page, "alice");
  expect(tokens.access_token).toBeTruthy();
  expect(tokens.refresh_token).toBeTruthy();
  expect(tokens.id_token).toBeTruthy();
  const response = await page.request.get(issuer + "/userinfo", {
    headers: bearer(tokens.access_token),
  });
  expect(response.status()).toBe(200);
  expect(await response.json()).toMatchObject({
    sub: identities().alice.userId,
    preferred_username: "alice",
    email_verified: false,
  });
  const logout = new URLSearchParams({
    client_id: "browser-spa",
    post_logout_redirect_uri: issuer + "/portal-admin/logged-out.html",
    state: "logout-state",
  });
  await page.goto(issuer + "/logout?" + logout);
  await page
    .getByRole("button", { name: "Cerrar sesión", exact: true })
    .click();
  await expect(page).toHaveURL(/logged-out\.html\?state=logout-state/);
  await page.goto(flow({ prompt: "none" }).url);
  await expect(page).toHaveURL(/e2e-callback\.html\?error=login_required/);
  expect(errors).toEqual([]);
});

test("«Recordar mi usuario» guarda solo el nombre y nunca la contraseña", async ({
  page,
}) => {
  const currentFlow = flow();
  await page.goto(currentFlow.url);
  await expect(page.locator("#username")).toHaveValue("");
  await page.locator("#username").fill("alice");
  await page.locator("#rememberUser").check();
  await page.locator("#password").fill("incorrecta");
  await page.locator("#submitBtn").click();
  await page.waitForURL(/error/);
  await page.goto(currentFlow.url);
  await expect(page.locator("#username")).toHaveValue("alice");
  await expect(page.locator("#rememberUser")).toBeChecked();
  await expect(page.locator("#password")).toHaveValue("");
  const stored = await page.evaluate(() =>
    JSON.stringify(Object.entries(localStorage)),
  );
  expect(stored).not.toContain("incorrecta");
  await page.locator("#rememberUser").uncheck();
  await page.locator("#password").fill("x");
  await page.locator("#submitBtn").click();
  await page.waitForURL(/error/);
  await page.goto(currentFlow.url);
  await expect(page.locator("#username")).toHaveValue("");
});

test("Con varias cuentas recordadas el login ofrece elegir una, como en Google", async ({
  page,
}) => {
  const currentFlow = flow();
  await page.goto(currentFlow.url);
  await page.evaluate(() =>
    localStorage.setItem(
      "auth.rememberedUsers",
      JSON.stringify(["alice", "bob"]),
    ),
  );
  await page.goto(currentFlow.url);
  await expect(page.locator("#accountChooser")).toBeVisible();
  await expect(page.locator("#username")).toBeHidden();
  await page.getByRole("button", { name: /bob/ }).first().click();
  await expect(page.locator("#username")).toHaveValue("bob");
  await expect(page.locator("#password")).toBeFocused();
  await page.goto(currentFlow.url);
  await page
    .getByRole("button", { name: "Quitar de este navegador: alice" })
    .click();
  await expect(page.locator("#username")).toHaveValue("bob");
  await expect(page.locator("#accountChooser")).toBeHidden();
  expect(
    await page.evaluate(() => localStorage.getItem("auth.rememberedUsers")),
  ).toBe('["bob"]');
});

test("MFA rechaza un valor incorrecto y acepta la coordenada del usuario", async ({
  page,
}) => {
  const currentFlow = await login(page, "mfa");
  await expect(page).toHaveURL(/\/mfa(?:\.html)?(?:\?|$)/);
  await expect(page.locator("#msg-card")).toBeVisible();
  await page.locator("#code").fill("incorrect");
  await page.getByRole("button", { name: "Confirmar", exact: true }).click();
  await expect(page.locator("#err")).toBeVisible();
  await expect(page.locator("#msg-card")).toBeVisible();
  const cell = await page.locator("#cell").innerText();
  const value = identities().mfa.cells[cell];
  expect(value).toBeTruthy();
  await page.locator("#code").fill(value);
  await page.getByRole("button", { name: "Confirmar", exact: true }).click();
  const code = await accept(page, currentFlow);
  const response = await exchange(page.request, code, currentFlow.verifier);
  expect(response.status()).toBe(200);
  const body = await response.json();
  const claims = JSON.parse(
    Buffer.from(body.id_token.split(".")[1], "base64url").toString("utf8"),
  );
  expect(claims.auth_time).toBeTruthy();
  expect(claims.amr).toEqual([
    "pwd",
    "mfa",
    "urn:construk:amr:coordinate_card",
  ]);
});

test("contraseña temporal exige cambio y la credencial anterior deja de funcionar", async ({
  page,
}) => {
  await login(page, "temporary");
  await expect(page).toHaveURL(/\/password\.html/);
  await expect(page.locator("#policyMsg")).toBeVisible();
  await page.locator("#oldPwd").fill(password);
  await page.locator("#newPwd").fill("NewBrowser!2026");
  await page.locator("#confirmPwd").fill("Different!2026");
  await page.getByRole("button", { name: "Actualizar contraseña" }).click();
  await expect(page.locator("#errorMsg")).toBeVisible();
  await page.locator("#confirmPwd").fill("NewBrowser!2026");
  await page.getByRole("button", { name: "Actualizar contraseña" }).click();
  await expect(page).toHaveURL(/login\.html\?transaction_id=.*&changed/);
  await login(page, "temporary");
  await expect(page).toHaveURL(/login\.html\?transaction_id=.*&error=/);
  const currentFlow = await login(page, "temporary", "NewBrowser!2026");
  const code = await accept(page, currentFlow);
  expect(
    (await exchange(page.request, code, currentFlow.verifier)).status(),
  ).toBe(200);
});

test("rechazo de consentimiento devuelve el estado sin emitir código", async ({
  page,
}) => {
  const currentFlow = await login(page, "denied");
  await expect(page).toHaveURL(/\/consent(?:\.html)?(?:\?|$)/);
  await page.getByRole("button", { name: "Rechazar", exact: true }).click();
  await expect(page).toHaveURL(/e2e-callback\.html\?error=access_denied/);
  const returned = new URL(page.url());
  expect(returned.searchParams.get("state")).toBe(currentFlow.state);
  expect(returned.searchParams.has("code")).toBe(false);
});

test("CSRF, cookies, CSP y redirects impiden acciones no autorizadas", async ({
  page,
  context,
}) => {
  await page.goto(flow().url);
  await expect(page).toHaveURL(/login\.html/);
  const missingCsrf = await page.request.post(issuer + "/login", {
    form: { username: "csrf", password },
    maxRedirects: 0,
  });
  // Error dispatch preserves the rejected HTTP status and never authenticates the user.
  expect(missingCsrf.status()).toBe(403);
  expect(missingCsrf.headers().location).toBeUndefined();
  const rejectedLogin = await page.request.get(flow({ prompt: "none" }).url, {
    maxRedirects: 0,
  });
  expect(rejectedLogin.status()).toBe(302);
  expect(rejectedLogin.headers().location).toContain("error=login_required");
  await signedIn(page, "csrf");
  const cookies = await context.cookies();
  const session = cookies.find((cookie) => cookie.name === "JSESSIONID");
  expect(session.httpOnly).toBe(true);
  expect(session.sameSite).toBe("Lax");
  expect(cookies.find((cookie) => cookie.name === "XSRF-TOKEN").httpOnly).toBe(
    false,
  );
  const invalidCancel = await page.request.post(issuer + "/mfa/cancel", {
    maxRedirects: 0,
  });
  expect(invalidCancel.status()).toBe(403);
  const invalidLogout = await page.request.post(issuer + "/logout", {
    form: {
      client_id: "browser-spa",
      post_logout_redirect_uri: issuer + "/portal-admin/logged-out.html",
    },
    maxRedirects: 0,
  });
  expect(invalidLogout.status()).toBe(403);
  const stillAuthenticated = await page.request.get(
    flow({ prompt: "none" }).url,
    { maxRedirects: 0 },
  );
  expect(stillAuthenticated.status()).toBe(302);
  expect(stillAuthenticated.headers().location).toContain("code=");
  const headers = await page.request.get(issuer + "/login.html");
  expect(headers.headers()["content-security-policy"]).toContain(
    "script-src 'self'",
  );
  expect(headers.headers()["cache-control"]).toContain("no-store");
  expect(headers.headers()["x-content-type-options"]).toBe("nosniff");
  const untrusted = flow({ redirect_uri: "https://attacker.test/collect" });
  const response = await page.request.get(untrusted.url, { maxRedirects: 0 });
  expect(response.status()).toBe(400);
  expect(response.headers().location).toBeUndefined();
});

test("contextos separados y bearer real no acceden a perfiles ajenos ni a superadmin", async ({
  page,
  browser,
}) => {
  const first = await signedIn(page, "bob");
  const separate = await browser.newContext();
  try {
    const secondPage = await separate.newPage();
    await secondPage.goto(issuer + "/consent/status");
    await expect(secondPage).toHaveURL(/login\.html/);
    const second = await signedIn(secondPage, "alice");
    const own = await page.request.get(
      issuer + `/admin/user/${identities().bob.userId}/profile`,
      { headers: bearer(first.access_token) },
    );
    expect(own.status()).toBe(200);
    const foreign = await page.request.get(
      issuer + `/admin/user/${identities().alice.userId}/profile`,
      { headers: bearer(first.access_token) },
    );
    expect(foreign.status()).toBe(403);
    const privileged = await page.request.get(
      issuer + "/admin/superadmin/keys",
      { headers: bearer(first.access_token) },
    );
    expect(privileged.status()).toBe(403);
    const apps = await secondPage.request.get(issuer + "/admin/apps", {
      headers: bearer(second.access_token),
    });
    expect(apps.status()).toBe(403);
  } finally {
    await separate.close();
  }
});

test("canje simultáneo de código tiene un ganador y reutilizar refresh revoca su familia", async ({
  page,
}) => {
  const currentFlow = await login(page, "race");
  const code = await accept(page, currentFlow);
  const responses = await Promise.all([
    exchange(page.request, code, currentFlow.verifier),
    exchange(page.request, code, currentFlow.verifier),
  ]);
  expect(responses.map((response) => response.status()).sort()).toEqual([
    200, 400,
  ]);
  const original = await responses
    .find((response) => response.status() === 200)
    .json();
  const refresh = (value) =>
    page.request.post(issuer + "/token", {
      form: {
        grant_type: "refresh_token",
        client_id: "browser-spa",
        refresh_token: value,
      },
    });
  const rejectedRefresh = await refresh(original.refresh_token);
  expect(rejectedRefresh.status()).toBe(400);
  expect(await rejectedRefresh.json()).toMatchObject({
    error: "invalid_grant",
  });
  expect(
    (
      await page.request.get(issuer + "/userinfo", {
        headers: bearer(original.access_token),
      })
    ).status(),
  ).toBe(401);
  // A fresh grant isolates refresh replay from the code replay that revoked the first one.
  const freshFlow = await login(
    page,
    "race",
    password,
    flow({ prompt: "login consent" }),
  );
  const freshCode = await accept(page, freshFlow);
  const freshResponse = await exchange(
    page.request,
    freshCode,
    freshFlow.verifier,
  );
  expect(freshResponse.status()).toBe(200);
  const fresh = await freshResponse.json();
  const rotatedResponse = await refresh(fresh.refresh_token);
  expect(rotatedResponse.status()).toBe(200);
  const rotated = await rotatedResponse.json();
  expect(rotated.refresh_token).not.toBe(fresh.refresh_token);
  const replay = await refresh(fresh.refresh_token);
  expect(replay.status()).toBe(400);
  expect(await replay.json()).toMatchObject({ error: "invalid_grant" });
  expect(
    (
      await page.request.get(issuer + "/userinfo", {
        headers: bearer(rotated.access_token),
      })
    ).status(),
  ).toBe(401);
  expect((await refresh(rotated.refresh_token)).status()).toBe(400);
});
// The shared fixture uses the default five-attempt policy; this runs after the successful MFA case.
test("el bloqueo MFA conserva el contexto, muestra el motivo y permite cancelar", async ({
  page,
}) => {
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const currentFlow = await login(page, "mfa");
  await expect(page.locator("#msg-card")).toBeVisible();
  const transaction = new URL(page.url()).searchParams.get("transaction_id");
  for (let attempt = 0; attempt < 5; attempt++) {
    await page.locator("#code").fill("incorrect");
    await page.getByRole("button", { name: "Confirmar", exact: true }).click();
    await expect(page.locator("#err")).toBeVisible();
  }
  await expect(page).toHaveURL(
    /\/auth-server\/mfa\.html\?transaction_id=.*&locked=/,
  );
  expect(new URL(page.url()).searchParams.get("transaction_id")).toBe(
    transaction,
  );
  await expect(page.locator("#err")).toContainText("bloqueada");
  await expect(
    page.getByRole("button", { name: "Confirmar", exact: true }),
  ).toBeDisabled();
  await page.getByRole("button", { name: "Cancelar", exact: true }).click();
  await expect(page).toHaveURL(/e2e-callback\.html\?error=access_denied/);
  expect(new URL(page.url()).searchParams.get("state")).toBe(currentFlow.state);
  expect(errors).toEqual([]);
});
