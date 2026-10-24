const { test, expect } = require("@playwright/test");
const { issuer, login } = require("../../support/auth-server/oauth.cjs");
async function resetForm(page) {
  await page.goto(issuer + "/recover.html");
  await expect(
    page.getByRole("button", { name: "Recargar página", exact: true }),
  ).toBeHidden();
  await page
    .getByLabel("Credencial recibida por correo")
    .fill("private-credential");
  await page
    .getByLabel("Nueva contraseña", { exact: true })
    .fill("PrivatePassword123!");
  await page.getByLabel("Repetir nueva contraseña").fill("PrivatePassword123!");
}
for (const [status, text] of [
  [403, "Recarga la página"],
  [429, "Espera al menos un minuto"],
  [503, "No se pudo confirmar el resultado"],
]) {
  test(`recuperación explica ${status === 503 ? "un fallo temporal" : "el rechazo " + status} sin exponer ni reenviar secretos`, async ({
    page,
  }) => {
    let posts = 0;
    await page.route("**/password/recovery/confirm", async (route) => {
      posts++;
      await route.fulfill({
        status,
        contentType: "application/json",
        body: '{"private":"SMTP_PASSWORD_INTERNAL"}',
      });
    });
    await resetForm(page);
    await page
      .getByRole("button", { name: "Restablecer contraseña", exact: true })
      .click();
    const alert = page.getByRole("alert");
    await expect(alert).toContainText(text);
    await expect(alert).toBeFocused();
    await expect(page.getByLabel("Credencial recibida por correo")).toHaveValue(
      "",
    );
    await expect(
      page.getByLabel("Nueva contraseña", { exact: true }),
    ).toHaveValue("");
    expect(posts).toBe(1);
    expect(await page.locator("body").innerText()).not.toContain(
      "SMTP_PASSWORD_INTERNAL",
    );
    expect(
      await page.evaluate(() =>
        JSON.stringify({ ...localStorage, ...sessionStorage }),
      ),
    ).not.toContain("PrivatePassword");
    if (status === 403)
      await expect(
        page.getByRole("button", { name: "Recargar página", exact: true }),
      ).toBeVisible();
  });
}
test("salir de recuperación elimina secretos y permite volver sin reenviar el formulario", async ({
  page,
}) => {
  await resetForm(page);
  await page.goto(issuer + "/recover.html?requested");
  await page.goBack();
  await expect(page.getByLabel("Credencial recibida por correo")).toHaveValue(
    "",
  );
  await expect(
    page.getByLabel("Nueva contraseña", { exact: true }),
  ).toHaveValue("");
  await expect(
    page.getByRole("button", { name: "Restablecer contraseña", exact: true }),
  ).toBeEnabled();
});
test("un respaldo rechazado mantiene abierta su alternativa y anuncia el error", async ({
  page,
}) => {
  await login(page, "factor-target");
  await page.locator("#backupRecovery summary").click();
  await page
    .getByLabel("Código de respaldo", { exact: true })
    .fill("not-a-valid-backup");
  await page
    .getByRole("button", { name: "Usar respaldo", exact: true })
    .click();
  await expect(page.locator("#backupRecovery")).toHaveAttribute("open", "");
  await expect(page.getByRole("alert")).toContainText("respaldo no es válido");
  await expect(
    page.getByLabel("Código de respaldo", { exact: true }),
  ).toHaveValue("");
});
test("un reto caducado bloquea su envío sin impedir un respaldo vigente", async ({
  page,
}) => {
  await page.route("**/mfa/status?*", (route) =>
    route.fulfill({
      json: {
        method: "COORDINATE_CARD",
        cell: "A1",
        expEpoch: Math.floor(Date.now() / 1000) - 10,
      },
    }),
  );
  await login(page, "factor-admin-b");
  await expect(
    page.getByRole("button", { name: "Confirmar", exact: true }),
  ).toBeDisabled();
  await expect(page.locator("#countdown")).toContainText("Reto caducado");
  await page.locator("#backupRecovery summary").click();
  await expect(
    page.getByRole("button", { name: "Usar respaldo", exact: true }),
  ).toBeEnabled();
});
