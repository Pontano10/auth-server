const { test, expect } = require("@playwright/test");
const { flow } = require("../../support/auth-server/oauth.cjs");

test("la caída de PostgreSQL falla cerrada y no resucita estado local", async ({
  page,
}) => {
  const response = await page.request.get(flow({ prompt: "none" }).url, {
    maxRedirects: 0,
  });
  expect(response.status()).toBe(503);
  expect(response.headers()["retry-after"]).toBe("1");
  expect(response.headers()["cache-control"]).toContain("no-store");
});
