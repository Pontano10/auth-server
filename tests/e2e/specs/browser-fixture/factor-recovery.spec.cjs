const { test, expect } = require("@playwright/test");
const {
  issuer,
  identities,
  flow,
  login,
  accept,
  exchange,
  bearer,
} = require("../../support/auth-server/oauth.cjs");
async function authenticate(page, name, backup) {
  const current = await login(
    page,
    name,
    undefined,
    flow({ prompt: "login consent" }),
  );
  await expect(page).toHaveURL(/\/mfa(?:\.html)?(?:\?|$)/);
  if (backup) {
    await page
      .getByText("He perdido el factor: usar un código de respaldo", {
        exact: true,
      })
      .click();
    await page.getByLabel("Código de respaldo", { exact: true }).fill(backup);
    await page
      .getByRole("button", { name: "Usar respaldo", exact: true })
      .click();
  } else {
    await expect(page.locator("#msg-card")).toBeVisible();
    const cell = await page.locator("#cell").innerText();
    await page.locator("#code").fill(identities()[name].cells[cell]);
    await page.getByRole("button", { name: "Confirmar", exact: true }).click();
  }
  const code = await accept(page, current);
  const response = await exchange(page.request, code, current.verifier);
  expect(response.status()).toBe(200);
  return response.json();
}
function own(name) {
  return (
    issuer + "/admin/user/" + identities()[name].userId + "/factor-recovery"
  );
}
test("el respaldo es de un uso, conserva MFA y permite reponer la tarjeta con revocación", async ({
  page,
}) => {
  const original = await authenticate(page, "factor-backup");
  const generated = await page.request.post(own("factor-backup") + "/codes", {
    headers: bearer(original.access_token),
    data: {},
  });
  expect(generated.status()).toBe(200);
  const backups = (await generated.json()).codes;
  const next = await authenticate(page, "factor-backup", backups[0]);
  const claims = JSON.parse(
    Buffer.from(next.id_token.split(".")[1], "base64url").toString(),
  );
  expect(claims.amr).toContain("urn:construk:amr:recovery_code");
  const persisted = await page.evaluate(() =>
    JSON.stringify({ ...localStorage, ...sessionStorage }),
  );
  expect(persisted).not.toContain(backups[0]);
  expect(page.url()).not.toContain(backups[0]);
  const replacement = await page.request.post(
    own("factor-backup") + "/coordinate-card",
    { headers: bearer(next.access_token), data: {} },
  );
  expect(replacement.status()).toBe(200);
  expect((await replacement.json()).sessionsRevoked).toBe(true);
  expect(
    (
      await page.request.get(issuer + "/userinfo", {
        headers: bearer(original.access_token),
      })
    ).status(),
  ).toBe(401);
  expect(
    (
      await page.request.get(issuer + "/userinfo", {
        headers: bearer(next.access_token),
      })
    ).status(),
  ).toBe(401);
  const attempt = await login(
    page,
    "factor-backup",
    undefined,
    flow({ prompt: "login consent" }),
  );
  await expect(page).toHaveURL(/\/mfa(?:\.html)?(?:\?|$)/);
  await page
    .getByText("He perdido el factor: usar un código de respaldo", {
      exact: true,
    })
    .click();
  await page.getByLabel("Código de respaldo", { exact: true }).fill(backups[1]);
  await page
    .getByRole("button", { name: "Usar respaldo", exact: true })
    .click();
  await expect(page.locator("#err")).toBeVisible();
  expect(page.url()).not.toContain(backups[1]);
  expect(attempt.verifier).toBeTruthy();
});
test("dos administradores MFA distintos deben solicitar y aprobar la recuperación", async ({
  browser,
}) => {
  const a = await browser.newContext(),
    b = await browser.newContext();
  try {
    const ap = await a.newPage(),
      bp = await b.newPage();
    const actor = await authenticate(ap, "factor-admin-a"),
      other = await authenticate(bp, "factor-admin-b");
    const base =
      issuer +
      "/admin/superadmin/users/" +
      identities()["factor-target"].userId +
      "/factor-recovery";
    const pending = await ap.request.post(base + "/request", {
      headers: bearer(actor.access_token),
      data: { evidenceReference: "E2E-CASE-42" },
    });
    expect(pending.status()).toBe(200);
    const { requestId } = await pending.json();
    expect(
      (
        await ap.request.post(base + "/approve", {
          headers: bearer(actor.access_token),
          data: { requestId },
        })
      ).status(),
    ).toBe(403);
    const approved = await bp.request.post(base + "/approve", {
      headers: bearer(other.access_token),
      data: { requestId },
    });
    expect(approved.status()).toBe(200);
    expect((await approved.json()).sessionsRevoked).toBe(true);
    expect(
      (
        await bp.request.post(base + "/approve", {
          headers: bearer(other.access_token),
          data: { requestId },
        })
      ).status(),
    ).toBe(403);
  } finally {
    await a.close();
    await b.close();
  }
});
