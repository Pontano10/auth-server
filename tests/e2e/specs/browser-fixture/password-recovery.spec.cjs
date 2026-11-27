const { test, expect } = require("@playwright/test");
const fs = require("node:fs");
const path = require("node:path");
const {
  issuer,
  identities,
  flow,
  login,
  accept,
  exchange,
  signedIn,
  bearer,
  password,
} = require("../../support/auth-server/oauth.cjs");
const newPassword = "RecoveredBrowser123!";
async function receive(name) {
  const file = path.resolve(
    __dirname,
    "../../../../apps/auth-server/target/e2e/mail-" + name + ".txt",
  );
  // This file belongs to the test-only SMTP mock and is outside the HTTP static directory.
  await expect
    .poll(() => (fs.existsSync(file) ? fs.readFileSync(file, "utf8") : ""))
    .toMatch(/^[a-f0-9-]{36}\.[A-Za-z0-9_-]{43}$/);
  return fs.readFileSync(file, "utf8");
}
async function fillReset(page, credential, next = newPassword) {
  await page.getByLabel("Credencial recibida por correo").fill(credential);
  await page.getByLabel("Nueva contraseña", { exact: true }).fill(next);
  await page.getByLabel("Repetir nueva contraseña").fill(next);
  await page
    .getByRole("button", { name: "Restablecer contraseña", exact: true })
    .click();
}
test("recuperar contraseña cierra las credenciales anteriores y continúa el login sin guardar secretos", async ({
  page,
}) => {
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const issued = await signedIn(page, "recovery");
  const returning = flow({ prompt: "login" });
  await page.goto(returning.url);
  await page
    .getByRole("link", { name: "He olvidado mi contraseña", exact: true })
    .click();
  await expect(page).toHaveURL(/recover\.html\?transaction_id=/);
  if (process.env.AUTH_E2E_BRAND) {
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(page.locator(".brand-name")).toHaveText(
      process.env.AUTH_E2E_BRAND,
    );
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
    expect(
      (
        await page
          .getByRole("heading", { name: "Recuperar contraseña", exact: true })
          .boundingBox()
      ).y,
    ).toBeGreaterThanOrEqual(0);
    await page.screenshot({
      path: path.resolve(
        __dirname,
        "../../../../apps/auth-server/target/e2e/recovery-custom-brand.png",
      ),
      fullPage: true,
    });
  }
  await page.getByLabel("Nombre de usuario", { exact: true }).fill("recovery");
  await page
    .getByRole("button", { name: "Solicitar recuperación", exact: true })
    .click();
  await expect(page.getByRole("status")).toContainText(
    "Si la cuenta permite recuperación",
  );
  const credential = await receive("recovery");
  expect(
    await (
      await page.request.get(issuer + "/portal-admin/mail-recovery.txt")
    ).text(),
  ).not.toContain(credential);
  await fillReset(page, credential, "short");
  await expect(page.getByRole("alert")).toContainText("no cumple la política");
  await fillReset(page, credential);
  await expect(page).toHaveURL(/recover\.html\?changed&transaction_id=/);
  await expect(page.getByRole("status")).toContainText(
    "Contraseña restablecida",
  );
  expect(
    (
      await page.request.get(issuer + "/userinfo", {
        headers: bearer(issued.access_token),
      })
    ).status(),
  ).toBe(401);
  expect(
    (
      await page.request.post(issuer + "/token", {
        form: {
          grant_type: "refresh_token",
          client_id: "browser-spa",
          refresh_token: issued.refresh_token,
        },
      })
    ).status(),
  ).toBe(400);
  const persisted = await page.evaluate(() =>
    JSON.stringify({ ...localStorage, ...sessionStorage }),
  );
  expect(persisted).not.toContain(credential);
  expect(persisted).not.toContain(newPassword);
  expect(page.url()).not.toContain(credential);
  await page
    .getByRole("link", { name: "Volver al inicio de sesión", exact: true })
    .click();
  await page.locator("#username").fill("recovery");
  await page.locator("#password").fill(password);
  await page.locator("#submitBtn").click();
  await expect(page.locator("#serverMessage")).toContainText("incorrectos");
  await page.locator("#username").fill("recovery");
  await page.locator("#password").fill(newPassword);
  await page.locator("#submitBtn").click();
  // Previously approved consent remains valid; recovery only invalidates authentication/credentials.
  await expect(page).toHaveURL(/e2e-callback\.html\?code=/);
  const returned = new URL(page.url());
  expect(returned.searchParams.get("state")).toBe(returning.state);
  const code = returned.searchParams.get("code");
  expect(
    (await exchange(page.request, code, returning.verifier)).status(),
  ).toBe(200);
  expect(errors).toEqual([]);
});
test("recuperar contraseña no omite ni sustituye el factor MFA existente", async ({
  page,
}) => {
  await page.goto(issuer + "/recover.html");
  await page.getByLabel("Nombre de usuario", { exact: true }).fill("recovery-mfa");
  await page
    .getByRole("button", { name: "Solicitar recuperación", exact: true })
    .click();
  const credential = await receive("recovery-mfa");
  await fillReset(page, credential);
  await expect(page.getByRole("status")).toContainText("factores habituales");
  const current = await login(page, "recovery-mfa", newPassword);
  await expect(page).toHaveURL(/\/mfa(?:\.html)?(?:\?|$)/);
  await page.locator("#code").fill("wrong");
  await page.getByRole("button", { name: "Confirmar", exact: true }).click();
  await expect(page.locator("#err")).toBeVisible();
  const cell = await page.locator("#cell").innerText();
  await page.locator("#code").fill(identities()["recovery-mfa"].cells[cell]);
  await page.getByRole("button", { name: "Confirmar", exact: true }).click();
  const code = await accept(page, current);
  const result = await exchange(page.request, code, current.verifier);
  expect(result.status()).toBe(200);
  const claims = JSON.parse(
    Buffer.from(
      (await result.json()).id_token.split(".")[1],
      "base64url",
    ).toString("utf8"),
  );
  expect(claims.amr).toContain("urn:construk:amr:coordinate_card");
});
