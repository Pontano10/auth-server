const { test, expect } = require("@playwright/test");
const {
  password,
  flow,
  login,
  accept,
  exchange,
  signedIn,
  issuer,
  bearer,
} = require("../../support/auth-server/oauth.cjs");
async function virtual(page, backup = true) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send(
    "WebAuthn.addVirtualAuthenticator",
    {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
        defaultBackupEligibility: backup,
        defaultBackupState: backup,
      },
    },
  );
  return { cdp, authenticatorId };
}
async function csrf(page) {
  return (
    (await page.context().cookies()).find((c) => c.name === "XSRF-TOKEN")
      ?.value || ""
  );
}
// Pace the one-second fixture option budget; production defaults remain unchanged.
async function pace() {
  await new Promise((resolve) => setTimeout(resolve, 1100));
}
async function prove(page) {
  await pace();
  await page.getByRole("button", { name: "Usar passkey", exact: true }).click();
  await expect(page).toHaveURL(/\/consent(?:\.html)?\?/);
}
async function signInPasskey(page, name) {
  const f = await login(
    page,
    name,
    password,
    flow({ prompt: "login consent" }),
  );
  await expect(
    page.getByRole("heading", { name: "Verificar con passkey" }),
  ).toBeVisible();
  await prove(page);
  const code = await accept(page, f);
  const response = await exchange(page.request, code, f.verifier);
  expect(response.status()).toBe(200);
  return response.json();
}
async function enroll(page, label) {
  await page.goto(issuer + "/passkeys");
  await expect(page.locator("#credentials")).toBeVisible();
  await page.locator("#label").fill(label);
  await page
    .getByRole("button", { name: "Inscribir passkey", exact: true })
    .click();
  await expect(page.locator("#result")).toContainText("Passkey inscrita");
}
test("passkeys: alta, MFA OIDC, SSO, refresh, segunda clave y retirada con revocación", async ({
  page,
}) => {
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const authenticator = await virtual(page, true);
  const previous = await signedIn(page, "alice");
  await enroll(page, "Principal");
  expect(
    (
      await page.request.get(issuer + "/userinfo", {
        headers: bearer(previous.access_token),
      })
    ).status(),
  ).toBe(401);
  const tokens = await signInPasskey(page, "alice");
  expect(tokens.access_token.split(".").length).toBe(
    process.env.AUTH_E2E_TOKEN_FORMAT === "JWT" ? 3 : 1,
  );
  const claims = JSON.parse(
    Buffer.from(tokens.id_token.split(".")[1], "base64url").toString(),
  );
  expect(claims.amr).toContain("urn:construk:amr:webauthn");
  const refreshed = await page.request.post(issuer + "/token", {
    form: {
      grant_type: "refresh_token",
      client_id: "browser-spa",
      refresh_token: tokens.refresh_token,
    },
  });
  expect(refreshed.status()).toBe(200);
  const refreshedTokens = await refreshed.json();
  const refreshedClaims = JSON.parse(
    Buffer.from(refreshedTokens.id_token.split(".")[1], "base64url").toString(),
  );
  expect(refreshedClaims.auth_time).toBe(claims.auth_time);
  const quiet = flow({ prompt: "none" });
  await page.goto(quiet.url);
  await expect(page).toHaveURL(/e2e-callback\.html\?code=/);
  await page.goto(issuer + "/passkeys");
  await expect(page.locator("#credentials")).toContainText("Principal");
  await expect(page.locator("#credentials")).toContainText(
    "admite sincronización",
  );
  expect(
    (
      await authenticator.cdp.send("WebAuthn.getCredentials", {
        authenticatorId: authenticator.authenticatorId,
      })
    ).credentials.length,
  ).toBe(1);
  await authenticator.cdp.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: authenticator.authenticatorId,
  });
  const second = await virtual(page, true);
  await page.locator("#label").fill("Reserva");
  await pace();
  await page
    .getByRole("button", { name: "Inscribir passkey", exact: true })
    .click();
  await expect(page.locator("#result")).toContainText("Passkey inscrita");
  const current = await signInPasskey(page, "alice");
  await page.goto(issuer + "/passkeys");
  page.once("dialog", (d) => d.accept());
  await page
    .getByRole("button", { name: "Retirar Principal", exact: true })
    .click();
  await expect(page.locator("#result")).toContainText("Passkey retirada");
  expect(
    (
      await page.request.get(issuer + "/userinfo", {
        headers: bearer(current.access_token),
      })
    ).status(),
  ).toBe(401);
  await signInPasskey(page, "alice");
  await page.goto(issuer + "/passkeys");
  page.once("dialog", (d) => d.accept());
  await page
    .getByRole("button", { name: "Retirar Reserva", exact: true })
    .click();
  await expect(page.locator("#error")).toBeVisible();
  await expect(page.locator("#credentials")).toContainText("Reserva");
  expect(
    (
      await second.cdp.send("WebAuthn.getCredentials", {
        authenticatorId: second.authenticatorId,
      })
    ).credentials.length,
  ).toBe(1);
  expect(errors).toEqual([]);
});
test("passkeys: CSRF, cancelación y replay de una ceremonia ya completada", async ({
  page,
}) => {
  await virtual(page, false);
  await signedIn(page, "bob");
  const denied = await page.request.post(
    issuer + "/passkeys/register/options",
    { data: { label: "Ajena", enforce: true } },
  );
  expect(denied.status()).toBe(403);
  await enroll(page, "Bob");
  const f = await login(page, "bob");
  await expect(
    page.getByRole("heading", { name: "Verificar con passkey" }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Cancelar y volver" }).click();
  await expect(page).toHaveURL(/e2e-callback\.html\?error=access_denied/);
  expect(new URL(page.url()).searchParams.get("state")).toBe(f.state);
  const attempt = await login(
    page,
    "bob",
    password,
    flow({ prompt: "login consent" }),
  );
  const sent = page.waitForRequest((r) =>
    r.url().includes("/mfa/passkey/verify"),
  );
  await prove(page);
  const wire = await sent;
  const code = await accept(page, attempt);
  expect((await exchange(page.request, code, attempt.verifier)).status()).toBe(
    200,
  );
  const replay = await page.request.post(wire.url(), {
    data: wire.postDataJSON(),
    headers: { "X-XSRF-TOKEN": decodeURIComponent(await csrf(page)) },
  });
  expect(replay.status()).toBe(401);
});

test("passkeys: recuperación limitada sustituye llaves sin conceder acceso", async ({
  page,
}) => {
  const original = await virtual(page);
  const initial = await signedIn(page, "race");
  await enroll(page, "Perdida");
  const tokens = await signInPasskey(page, "race");
  const sub = JSON.parse(
    Buffer.from(tokens.id_token.split(".")[1], "base64url").toString(),
  ).sub;
  const issued = await page.request.post(
    issuer + "/admin/user/" + sub + "/factor-recovery/codes",
    { headers: bearer(tokens.access_token), data: {} },
  );
  expect(issued.status()).toBe(200);
  const backups = await issued.json();
  await original.cdp.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: original.authenticatorId,
  });
  await virtual(page);
  await login(page, "race", password, flow({ prompt: "login consent" }));
  await page.getByText("He perdido mis passkeys", { exact: true }).click();
  await page.locator("#backupCode").fill(backups.codes[0]);
  await page
    .getByRole("button", { name: "Iniciar recuperación", exact: true })
    .click();
  await expect(page).toHaveURL(/passkey-recovery.html\?transaction_id=/);
  const quiet = await page.request.get(flow({ prompt: "none" }).url, {
    maxRedirects: 0,
  });
  expect(quiet.headers().location).toContain("error=interaction_required");
  await page.locator("#label").fill("Recuperada");
  await pace();
  await page
    .getByRole("button", { name: "Inscribir passkey", exact: true })
    .click();
  await expect(page.locator("#result")).toContainText("Passkey inscrita");
  expect(
    (
      await page.request.get(issuer + "/userinfo", {
        headers: bearer(tokens.access_token),
      })
    ).status(),
  ).toBe(401);
  await signInPasskey(page, "race");
  await page.goto(issuer + "/passkeys");
  await expect(page.locator("#credentials")).toContainText("Recuperada");
  await expect(page.locator("#credentials")).not.toContainText("Perdida");
});

test("passkeys: sin user verification no hay MFA y los claims reflejan la prueba real", async ({
  page,
}) => {
  const authenticator = await virtual(page);
  await signedIn(page, "passkey-uv");
  await enroll(page, "Sin UV");
  await authenticator.cdp.send("WebAuthn.setUserVerified", {
    authenticatorId: authenticator.authenticatorId,
    isUserVerified: false,
  });
  await login(page, "passkey-uv", password, flow({ prompt: "login consent" }));
  await expect(
    page.getByRole("heading", { name: "Verificar con passkey" }),
  ).toBeVisible();
  await pace();
  await page.getByRole("button", { name: "Usar passkey", exact: true }).click();
  await expect(page.locator("#error")).toBeVisible();
  await expect(page).not.toHaveURL(/\/consent(?:\.html)?\?/);
  await authenticator.cdp.send("WebAuthn.setUserVerified", {
    authenticatorId: authenticator.authenticatorId,
    isUserVerified: true,
  });
  const before = Math.floor(Date.now() / 1000);
  const tokens = await signInPasskey(page, "passkey-uv");
  const claims = JSON.parse(
    Buffer.from(tokens.id_token.split(".")[1], "base64url").toString(),
  );
  expect(claims.amr).toEqual(
    expect.arrayContaining(["pwd", "mfa", "urn:construk:amr:webauthn"]),
  );
  expect(claims.auth_time).toBeGreaterThanOrEqual(before - 5);
});
