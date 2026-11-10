const { test: base, expect } = require("@playwright/test");
let sharedContext;
const test = base.extend({
  page: async ({}, use) => {
    const page = await sharedContext.newPage();
    try {
      await use(page);
    } finally {
      await page.close();
    }
  },
});
const { consumer } = require("../../support/auth-server/consumer.cjs");
const {
  issuer,
  identities,
  flow,
  accept,
  exchange,
  signedIn,
  bearer,
} = require("../../support/auth-server/oauth.cjs");
const fs = require("node:fs");
const path = require("node:path");
const observations = [];
let probe;
let admin;
const userPath = () => issuer + "/admin/user/" + identities().alice.userId;
async function list(page) {
  const response = await page.request.get(userPath() + "/sessions?size=100", {
    headers: bearer(admin.access_token),
  });
  expect(response.status()).toBe(200);
  return (await response.json()).items;
}
async function issue(
  page,
  clientId,
  offline = true,
  scope = "openid profile email",
) {
  const before = new Set((await list(page)).map((s) => s.id));
  const current = flow({
    client_id: clientId,
    scope: scope + (offline ? " offline_access" : ""),
  });
  await page.goto(current.url);
  const code = await accept(page, current);
  const response = await exchange(
    page.request,
    code,
    current.verifier,
    clientId,
  );
  expect(response.status()).toBe(200);
  const body = await response.json();
  const fresh = (await list(page)).filter((s) => !before.has(s.id));
  expect(fresh).toHaveLength(1);
  return { ...body, familyId: fresh[0].id };
}
async function resource(page, mode, access) {
  return page.request.get(probe.origin + "/" + mode, {
    headers: bearer(access),
  });
}
async function revoke(page, issued) {
  const response = await page.request.post(
    userPath() + "/sessions/" + issued.familyId + "/revoke",
    { headers: bearer(admin.access_token), data: {} },
  );
  expect(response.status()).toBe(200);
}
async function health(page) {
  return (await page.request.get(probe.origin + "/health")).json();
}

test.beforeAll(async ({ browser }) => {
  sharedContext = await browser.newContext();
  const page = await sharedContext.newPage();
  try {
    admin = await signedIn(page, "alice");
  } finally {
    await page.close();
  }
});
test.beforeEach(async () => {
  probe = await consumer(issuer);
  expect(probe.processId).not.toBe(process.pid);
  expect(probe.processId).not.toBe(identities().processId);
});
test.afterEach(async ({}, info) => {
  observations.push({
    name: info.title,
    passed: info.status === info.expectedStatus,
    consumerProcessId: probe?.processId,
  });
  await probe?.close();
  probe = undefined;
});
test.afterAll(async () => {
  await sharedContext?.close();
  fs.writeFileSync(
    path.resolve(
      __dirname,
      "../../../../apps/auth-server/target/e2e/consumer-observations.json",
    ),
    JSON.stringify(
      {
        independentProcess: true,
        opProcessId: identities().processId,
        workerProcessId: process.pid,
        validator: "oauth4webapi@3.8.8",
        tests: observations,
      },
      null,
      2,
    ),
  );
});

for (const format of ["opaque", "jwt"]) {
  for (const offline of [false, true]) {
    test(`${format}: revocación selectiva con ${offline ? "refresh" : "solo acceso"} en consumidor independiente`, async ({
      page,
    }) => {
      const selected = await issue(page, "consumer-" + format, offline);
      const untouched = await issue(page, "consumer-" + format, offline);
      expect(Boolean(selected.refresh_token)).toBe(offline);
      for (const issued of [selected, untouched])
        expect(
          (await resource(page, "online", issued.access_token)).status(),
        ).toBe(200);
      const counts = (await health(page)).counts.introspection;
      expect(
        (await resource(page, "online", selected.access_token)).status(),
      ).toBe(200);
      expect((await health(page)).counts.introspection).toBe(counts + 1);
      const local = await resource(page, "local", selected.access_token);
      expect(local.status()).toBe(format === "jwt" ? 200 : 401);
      if (format === "jwt") {
        const accepted = await local.json();
        expect(accepted.roles).toEqual(["ROLE_CONSUMER_reader"]);
        expect(
          accepted.roles.some((role) => role.startsWith("ROLE_GLOBAL_")),
        ).toBe(false);
        const claims = JSON.parse(
          Buffer.from(selected.access_token.split(".")[1], "base64url"),
        );
        expect(claims.exp - claims.iat).toBe(300);
        expect(selected.expires_in).toBe(300);
      }
      await revoke(page, selected);
      expect(
        (await resource(page, "online", selected.access_token)).status(),
      ).toBe(401);
      expect(
        (await resource(page, "online", untouched.access_token)).status(),
      ).toBe(200);
      expect(
        (await resource(page, "local", selected.access_token)).status(),
      ).toBe(format === "jwt" ? 200 : 401);
      if (offline) {
        const refreshed = await page.request.post(issuer + "/token", {
          form: {
            grant_type: "refresh_token",
            client_id: "consumer-" + format,
            refresh_token: selected.refresh_token,
          },
        });
        expect(refreshed.status()).toBe(400);
        expect(await refreshed.json()).toMatchObject({
          error: "invalid_grant",
        });
      }
    });
  }
  test(`${format}: la caché positiva termina exactamente en su TTL tras revocar`, async ({
    page,
  }) => {
    const issued = await issue(page, "consumer-" + format);
    const initial = await health(page);
    await probe.configure({ clock: initial.now });
    expect((await resource(page, "cached", issued.access_token)).status()).toBe(
      200,
    );
    const filled = (await health(page)).counts.introspection;
    await revoke(page, issued);
    expect((await resource(page, "online", issued.access_token)).status()).toBe(
      401,
    );
    await probe.configure({ clock: initial.now + initial.cacheTtlMs - 1 });
    expect((await resource(page, "cached", issued.access_token)).status()).toBe(
      200,
    );
    expect((await health(page)).counts.introspection).toBe(filled + 1);
    await probe.configure({ clock: initial.now + initial.cacheTtlMs });
    expect((await resource(page, "cached", issued.access_token)).status()).toBe(
      401,
    );
  });
  test(`${format}: una caída de introspección no prolonga un resultado expirado`, async ({
    page,
  }) => {
    const issued = await issue(page, "consumer-" + format);
    const initial = await health(page);
    await probe.configure({ clock: initial.now });
    expect((await resource(page, "cached", issued.access_token)).status()).toBe(
      200,
    );
    await probe.configure({ clock: initial.now, offline: true });
    expect((await resource(page, "online", issued.access_token)).status()).toBe(
      503,
    );
    expect((await resource(page, "cached", issued.access_token)).status()).toBe(
      200,
    );
    await probe.configure({
      clock: initial.now + initial.cacheTtlMs,
      offline: true,
    });
    expect((await resource(page, "cached", issued.access_token)).status()).toBe(
      503,
    );
    await probe.configure({ clock: initial.now + initial.cacheTtlMs + 1 });
    expect((await resource(page, "online", issued.access_token)).status()).toBe(
      200,
    );
  });
  test(`${format}: expiración real acota la caché aunque su TTL sea superior`, async ({
    page,
  }) => {
    const issued = await issue(page, "consumer-" + format + "-short", false);
    const accepted = await resource(page, "cached", issued.access_token);
    expect(accepted.status()).toBe(200);
    const claims = await accepted.json();
    expect(claims.exp * 1000 - Date.now()).toBeLessThan(3500);
    expect((await health(page)).cacheTtlMs).toBeGreaterThan(
      issued.expires_in * 1000,
    );
    // The token lives about three seconds: on a loaded runner it may already
    // have expired here, so only demand acceptance while it is still valid.
    if (format === "jwt") {
      const stillValid = claims.exp * 1000 - Date.now() > 500;
      const local = (
        await resource(page, "local", issued.access_token)
      ).status();
      if (stillValid && Date.now() < claims.exp * 1000 - 100)
        expect(local).toBe(200);
    }
    await expect
      .poll(
        async () =>
          (await resource(page, "cached", issued.access_token)).status(),
        { timeout: 7000, intervals: [100] },
      )
      .toBe(401);
    expect((await resource(page, "online", issued.access_token)).status()).toBe(
      401,
    );
    if (format === "jwt")
      expect(
        (await resource(page, "local", issued.access_token)).status(),
      ).toBe(401);
    expect(Date.now()).toBeGreaterThanOrEqual(claims.exp * 1000);
  });
}

test("JWT: tolerancia máxima explícita y rechazo de tipo, firma, issuer, audiencia y permisos ajenos", async ({
  page,
}) => {
  const issued = await issue(page, "consumer-jwt");
  const claims = JSON.parse(
    Buffer.from(issued.access_token.split(".")[1], "base64url"),
  );
  for (const settings of [
    { issuer: issuer + "/wrong" },
    { audience: "ANOTHER_API" },
    { algorithms: ["ES256"] },
  ]) {
    await probe.configure(settings);
    expect((await resource(page, "local", issued.access_token)).status()).toBe(
      401,
    );
  }
  await probe.configure();
  for (const value of [issued.id_token, issued.refresh_token]) {
    expect((await resource(page, "local", value)).status()).toBe(401);
    expect((await resource(page, "online", value)).status()).toBe(401);
  }
  const parts = issued.access_token.split(".");
  parts[2] = (parts[2][0] === "a" ? "b" : "a") + parts[2].slice(1);
  expect((await resource(page, "local", parts.join("."))).status()).toBe(401);
  const restricted = await issue(page, "consumer-jwt", false, "openid email");
  expect(
    (await resource(page, "local", restricted.access_token)).status(),
  ).toBe(403);
  expect(
    (await resource(page, "online", restricted.access_token)).status(),
  ).toBe(403);
  expect((await resource(page, "online", admin.access_token)).status()).toBe(
    401,
  );
  await revoke(page, issued);
  await probe.configure({ clock: (claims.exp - 1) * 1000 });
  expect((await resource(page, "local", issued.access_token)).status()).toBe(
    200,
  );
  await probe.configure({ clock: claims.exp * 1000 });
  expect((await resource(page, "local", issued.access_token)).status()).toBe(
    401,
  );
  await probe.configure({ clock: (claims.exp + 59) * 1000, tolerance: 60 });
  expect((await resource(page, "local", issued.access_token)).status()).toBe(
    200,
  );
  await probe.configure({ clock: (claims.exp + 60) * 1000, tolerance: 60 });
  expect((await resource(page, "local", issued.access_token)).status()).toBe(
    401,
  );
});
